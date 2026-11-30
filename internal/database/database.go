package database

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/achille-roussel/sqlrange"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
	"github.com/cockroachdb/cockroach-go/v2/crdb"
	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	pgx_stdlib "github.com/jackc/pgx/v5/stdlib" // database/sql compatible driver for pgx
	_ "modernc.org/sqlite"

	"github.com/open-policy-agent/opa-control-plane/internal/authz"
	"github.com/open-policy-agent/opa-control-plane/internal/aws"
	"github.com/open-policy-agent/opa-control-plane/internal/config"
	"github.com/open-policy-agent/opa-control-plane/internal/jsonpatch"
	"github.com/open-policy-agent/opa-control-plane/internal/logging"
	"github.com/open-policy-agent/opa-control-plane/internal/progress"
	ext_authz "github.com/open-policy-agent/opa-control-plane/pkg/authz"
	"github.com/open-policy-agent/opa-control-plane/pkg/metrics"
)

const (
	sqlite = iota
	postgres
	mysql
	cockroach
)

const SQLiteMemoryOnlyDSN = "file::memory:?cache=shared"

// Database implements the database operations. It will hide any differences between the varying SQL databases from the rest of the codebase.
type Database struct {
	db            *sql.DB
	config        *config.Database
	rawRootConfig []byte
	kind          int
	schema        string
	log           *logging.Logger
	executeTx     func(context.Context, *sql.DB, *sql.TxOptions, func(*sql.Tx) error) error
	authorizer    ext_authz.Authorizer
	accessFactory ext_authz.AccessFactory
	metrics       *metrics.Metrics
}

func New() *Database {
	return &Database{
		executeTx:     executeTx,
		authorizer:    &authz.OPAuthorizer{},
		accessFactory: authz.NewAccess,
	}
}

// NewFromDB creates a Database from an existing *sql.DB connection pool.
// The driver must be one of: "sqlite3", "sqlite", "postgres", "pgx", "postgresql", "cockroachdb", "mysql".
// This allows sharing a single connection pool with external callers.
func NewFromDB(db *sql.DB, driver string) (*Database, error) {
	if db == nil {
		return nil, errors.New("db must not be nil")
	}
	d := &Database{
		db:            db,
		executeTx:     executeTx,
		authorizer:    &authz.OPAuthorizer{},
		accessFactory: authz.NewAccess,
	}
	switch driver {
	case "sqlite3", "sqlite":
		d.kind = sqlite
	case "postgres", "pgx", "postgresql":
		d.kind = postgres
	case "cockroachdb":
		d.kind = cockroach
		d.executeTx = crdb.ExecuteTx
	case "mysql":
		d.kind = mysql
	default:
		return nil, fmt.Errorf("unsupported driver: %s", driver)
	}
	return d, nil
}

func (d *Database) DB() *sql.DB {
	return d.db
}

func (d *Database) Dialect() (string, error) {
	switch d.kind {
	case sqlite:
		return "sqlite", nil
	case postgres:
		return "postgresql", nil
	case cockroach:
		return "cockroachdb", nil
	case mysql:
		return "mysql", nil
	default:
		return "", fmt.Errorf("unknown kind: %d", d.kind)
	}
}

type ListOptions struct {
	Limit  int
	Cursor string
	name   string

	// Stale allows the list query to read a slightly stale (a few seconds
	// old) snapshot via CockroachDB follower reads instead of the current
	// timestamp. Use this for internal bookkeeping reads (e.g. periodic
	// worker refresh) that don't need up-to-the-moment consistency and
	// would otherwise contend with concurrent writes to the same tables.
	// No-op on non-CockroachDB dialects.
	Stale bool
}

func (opts ListOptions) cursor() int64 {
	if opts.Cursor != "" {
		decoded, err := base64.URLEncoding.DecodeString(opts.Cursor)
		if err == nil {
			after, _ := strconv.ParseInt(string(decoded), 10, 64)
			return after
		}
	}
	return 0
}

func encodeCursor(id int64) string {
	cursor := strconv.FormatInt(id, 10)
	return base64.URLEncoding.EncodeToString([]byte(cursor))
}

func (d *Database) WithConfig(config *config.Database) *Database {
	d.config = config
	return d
}

func (d *Database) WithRawRootConfig(rawRootConfig []byte) *Database {
	d.rawRootConfig = rawRootConfig
	return d
}

// schemaIdent bounds a configured schema to a plain SQL identifier so it can be
// interpolated into search_path safely. Only lowercase is allowed: the
// identifier is interpolated unquoted, and Postgres/CockroachDB fold unquoted
// identifiers to lowercase, so a mixed-case name would silently resolve to a
// different schema than configured.
var schemaIdent = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// WithSchema makes OCP's unqualified table names resolve in the named schema
// (via search_path). Empty (the default) leaves search_path untouched,
// preserving existing deployments. No-op outside PostgreSQL and CockroachDB.
// Errors if schema isn't a plain identifier, so a misconfigured schema fails
// at setup rather than on every query.
func (d *Database) WithSchema(schema string) (*Database, error) {
	if schema != "" && !schemaIdent.MatchString(schema) {
		return nil, fmt.Errorf("invalid schema name %q", schema)
	}
	d.schema = schema
	return d, nil
}

func (d *Database) WithLogger(log *logging.Logger) *Database {
	d.log = log
	return d
}

func (d *Database) WithAuthorizer(authorizer ext_authz.Authorizer) *Database {
	d.authorizer = authorizer
	return d
}

func (d *Database) WithAccessFactory(accessFactory ext_authz.AccessFactory) *Database {
	d.accessFactory = accessFactory
	return d
}

// WithMetrics enables per-query metrics (count and duration by outcome) for
// this Database's connections. Pass nil to disable (the default).
func (d *Database) WithMetrics(m *metrics.Metrics) *Database {
	d.metrics = m
	return d
}

// instrumentConnector wraps connector with query metrics if metrics are
// configured, otherwise it returns connector unchanged.
func (d *Database) instrumentConnector(connector driver.Connector) driver.Connector {
	if d.metrics == nil {
		return connector
	}
	return newInstrumentedConnector(connector, d.metrics)
}

func (d *Database) InitDB(ctx context.Context) error {
	if d.rawRootConfig != nil {
		cfg, err := config.Parse(d.rawRootConfig)
		if err != nil {
			return err
		}
		d.config = cfg.Database
	}

	var err error
	switch {
	case d.config != nil && d.config.AWSRDS != nil:
		// There are three options for authentication to Amazon RDS:
		//
		// 1. Using a secret of type "password". This requires the database user configured with the password.
		// 2. Using a secret of type "aws_auth". The secret stores the AWS credentials to use to authenticate to the database. The database
		//    has no password configured for the user.
		// 3. Using no secret at all. In this case, the AWS SDK will use the default credential provider chain to authenticate to the database. It proceeds
		//    the following in order:
		//    a) Environment variables.
		//    b) Shared credentials file.
		//    c) If your application uses an ECS task definition or RunTask API operation, IAM role for tasks.
		//    d) If your application is running on an Amazon EC2 instance, IAM role for Amazon EC2.
		//
		// In case of the second and third option, the SQL driver will use the AWS SDK to regenerate an authentication token for
		// the database user as necessary.

		c := d.config.AWSRDS
		drv := c.Driver
		endpoint := os.ExpandEnv(c.Endpoint)
		region := os.ExpandEnv(c.Region)
		dbUser := os.ExpandEnv(c.DatabaseUser)
		dbName := os.ExpandEnv(c.DatabaseName)
		dsn := os.ExpandEnv(c.DSN)
		rootCertificates := c.RootCertificates

		var authCallback func(context.Context) (string, error)

		if d.config.AWSRDS.Credentials != nil {
			// Authentication options 1 and 2:
			authCallback = func(ctx context.Context) (string, error) {
				value, err := d.config.AWSRDS.Credentials.Resolve(ctx)
				if err != nil {
					return "", err
				}

				var password string

				switch value := value.(type) {
				case config.SecretPassword:
					password = value.Password
					if password == "" {
						return "", fmt.Errorf("missing or invalid password value in secret %q", d.config.AWSRDS.Credentials.Name)
					}

				case config.SecretAWS:
					credentials := aws.NewSecretCredentialsProvider(d.config.AWSRDS.Credentials)
					password, err = auth.BuildAuthToken(ctx, endpoint, region, dbUser, credentials)
					if err != nil {
						return "", err
					}

				default:
					return "", fmt.Errorf("unsupported secret type '%T' for RDS credentials", value)
				}

				d.log.Debugf("Using a secret for RDS authentication at %s", endpoint)

				return password, nil
			}

		} else {
			// Authentication option 3: no explicit credentials configured, use AWS default credential provider chain.
			awsCfg, err := aws.Config(ctx, region, nil)
			if err != nil {
				return err
			}

			authCallback = func(ctx context.Context) (string, error) {
				return auth.BuildAuthToken(ctx, endpoint, region, dbUser, awsCfg.Credentials)
			}

			d.log.Debugf("Using AWS default credential provider chain for RDS authentication at %s", endpoint)
		}

		var connector driver.Connector
		var err error

		switch drv {
		case "postgres":
			drv = "pgx" // Convenience
			fallthrough
		case "pgx":
			dbHost, dbPort, found := strings.Cut(endpoint, ":")
			if !found {
				return fmt.Errorf("invalid endpoint format, expected host:port, got %s", endpoint)
			}

			port, err := strconv.Atoi(dbPort)
			if err != nil {
				return fmt.Errorf("invalid port in endpoint, expected host:port, got %s", endpoint)
			}

			if port <= 0 || port > 65535 {
				return fmt.Errorf("invalid port number in endpoint, expected host:port, got %s", endpoint)
			}

			var cfg *pgx.ConnConfig
			if dsn != "" {
				cfg, err = pgx.ParseConfig(dsn)
				if err != nil {
					return err
				}

			} else {
				password, err := authCallback(ctx)
				if err != nil {
					return err
				}

				dsn := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=require", dbHost, port, dbUser, password, dbName)
				cfg, err = pgx.ParseConfig(dsn)
				if err != nil {
					return err
				}
			}

			connector = pgx_stdlib.GetConnector(*cfg)
			d.kind = postgres

		case "mysql":
			tlsConfigName := "true"
			if rootCertificates != "" {
				rootCertPool := x509.NewCertPool()
				pem, err := os.ReadFile(rootCertificates)
				if err != nil {
					return err
				}

				if ok := rootCertPool.AppendCertsFromPEM(pem); !ok {
					return errors.New("failed to process X.509 root certificate PEM file")
				}

				if err := mysqldriver.RegisterTLSConfig("custom", &tls.Config{
					RootCAs:    rootCertPool,
					MinVersion: tls.VersionTLS12,
				}); err != nil {
					return err
				}
				tlsConfigName = "custom"
			}

			var cfg *mysqldriver.Config
			if dsn != "" {
				cfg, err = mysqldriver.ParseDSN(dsn)
				if err != nil {
					return err
				}
				cfg.MultiStatements = true // required for migrations to work
				cfg.ParseTime = true       // required for scanning time.Time columns
			} else {
				cfg = newRDSMySQLConfig(dbUser, endpoint, dbName, tlsConfigName)

				_ = cfg.Apply(mysqldriver.BeforeConnect(func(ctx context.Context, config *mysqldriver.Config) error {
					config.Passwd, err = authCallback(ctx)
					return err
				}))
			}

			connector, err = mysqldriver.NewConnector(cfg)
			if err != nil {
				return err
			}
			d.kind = mysql
		default:
			return fmt.Errorf("unsupported AWS RDS driver: %s", drv)
		}

		d.db = sql.OpenDB(d.instrumentConnector(connector))

		d.log.Debugf("Connected to %s RDS instance at %s", drv, endpoint)

	case d.config == nil || d.config.SQL == nil || d.config.SQL.Driver == "sqlite3" || d.config.SQL.Driver == "sqlite":
		// Default to memory-only SQLite3 if no config is provided.
		var dsn string
		if d.config != nil && d.config.SQL != nil && d.config.SQL.DSN != "" {
			dsn = os.ExpandEnv(d.config.SQL.DSN)
		} else {
			dsn = SQLiteMemoryOnlyDSN
		}
		d.kind = sqlite
		d.db, err = sql.Open("sqlite", withBusyTimeout(dsn))
		if err != nil {
			return err
		}
		if _, err := d.db.ExecContext(ctx, "PRAGMA foreign_keys = ON"); err != nil {
			return err
		}

	case d.config.SQL.Driver == "postgres" || d.config.SQL.Driver == "pgx" || d.config.SQL.Driver == "cockroachdb":
		dsn := os.ExpandEnv(d.config.SQL.DSN)
		d.kind = postgres
		if d.config.SQL.Driver == "cockroachdb" {
			d.kind = cockroach // for tx specials
			d.executeTx = crdb.ExecuteTx
			if strings.HasPrefix(dsn, "cockroach") { // "cockroachdb://" or "cockroach://"
				idx := strings.Index(dsn, ":")
				dsn = "postgresql" + dsn[idx:]
			}
		}
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			return err
		}
		cfg.TLSConfig, err = tlsConfig(ctx, d.config.SQL.Credentials, cfg.TLSConfig)
		if err != nil {
			return err
		}
		d.db = sql.OpenDB(d.instrumentConnector(pgx_stdlib.GetConnector(*cfg)))

	case d.config.SQL.Driver == "mysql":
		dsn := os.ExpandEnv(d.config.SQL.DSN)
		d.kind = mysql
		cfg, err := mysqldriver.ParseDSN(dsn)
		if err != nil {
			return err
		}
		cfg.MultiStatements = true // required for migrations
		cfg.ParseTime = true       // required for scanning time.Time columns

		cfg.TLS, err = tlsConfig(ctx, d.config.SQL.Credentials, cfg.TLS)
		if err != nil {
			return err
		}

		conn, err := mysqldriver.NewConnector(cfg)
		if err != nil {
			return err
		}
		d.db = sql.OpenDB(d.instrumentConnector(conn))

	default:
		return errors.New("unsupported database connection type")
	}

	return nil
}

func tlsConfig(ctx context.Context, cred *config.SecretRef, dsn *tls.Config) (*tls.Config, error) {
	if cred == nil {
		return dsn, nil
	}

	value, err := cred.Resolve(ctx)
	if err != nil {
		return nil, err
	}
	creds, ok := value.(*config.SecretTLSCert)
	if !ok {
		return nil, fmt.Errorf("unsupported secret type '%T' for SQL credentials", value)
	}

	tc, err := creds.ToConfig(ctx)
	if err != nil {
		return nil, err
	}
	if dsn == nil {
		return tc, err
	}
	// Apply overrides from dsn: Root CA cert pool and "insecure skip verify" are taken from DSN,
	// client certs are merged.
	tc.InsecureSkipVerify = dsn.InsecureSkipVerify
	if len(dsn.Certificates) > 0 {
		tc.Certificates = append(dsn.Certificates, tc.Certificates...)
	}
	if dsn.RootCAs != nil {
		tc.RootCAs = dsn.RootCAs
	}

	return tc, nil
}

func (d *Database) CloseDB() {
	d.db.Close()
}

func (d *Database) SourcesDataGet(ctx context.Context, sourceName, path string, principal, tenant string) (any, bool, error) {
	path = filepath.ToSlash(path)
	return tx3(ctx, d, sourcesDataGet(ctx, d, sourceName, path, principal, tenant,
		func(bs []byte) (data any, err error) {
			return data, json.Unmarshal(bs, &data)
		}))
}

func (d *Database) SourcesDataPatch(ctx context.Context, sourceName, path string, principal, tenant string, patch jsonpatch.Patch) error {
	path = filepath.ToSlash(path)
	return tx1(ctx, d, func(tx *sql.Tx) error {
		previous, _, err := sourcesDataGet(ctx, d, sourceName, path, principal, tenant, func(bs []byte) ([]byte, error) { return bs, nil })(tx)
		if err != nil {
			return err
		}
		patched, err := jsonpatch.Apply(patch, previous)
		if err != nil {
			return err
		}
		return d.sourcesDataPut(ctx, sourceName, path, patched, principal, tenant)(tx)
	})
}

func sourcesDataGet[T any](ctx context.Context, d *Database, sourceName, path string, principal, tenant string,
	f func([]byte) (T, error),
) func(*sql.Tx) (T, bool, error) {
	return func(tx *sql.Tx) (T, bool, error) {
		var zero T
		if err := d.resourceExists(ctx, tx, tenant, "sources", sourceName); err != nil {
			return zero, false, err
		}

		ad := d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource("sources").WithPermission("sources.data.read").WithName(sourceName)
		expr, err := d.authorizer.Partial(ctx, ad, nil)
		if err != nil {
			return zero, false, err
		}

		conditions, args := expr.SQL(d.arg, []any{sourceName, path})

		args[0], err = d.lookupID(ctx, tx, tenant, "sources", sourceName)
		if err != nil {
			return zero, false, fmt.Errorf("lookup source name %s: %w", sourceName, err)
		}

		rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT
	data
FROM
	sources_data
WHERE source_id = %s AND path = %s AND (`+conditions+")", d.arg(0), d.arg(1)), args...)
		if err != nil {
			return zero, false, err
		}
		defer rows.Close()

		if !rows.Next() {
			return zero, false, nil
		}

		var bs []byte
		if err := rows.Scan(&bs); err != nil {
			return zero, false, err
		}

		data, err := f(bs)
		if err != nil {
			return zero, false, err
		}
		return data, true, nil
	}
}

func (d *Database) SourcesDataPut(ctx context.Context, sourceName, path string, data any, principal, tenant string) error {
	path = filepath.ToSlash(path)
	return tx1(ctx, d, d.sourcesDataPut(ctx, sourceName, path, data, principal, tenant))
}

func (d *Database) sourcesDataPut(ctx context.Context, sourceName, path string, data any, principal, tenant string) func(*sql.Tx) error {
	return func(tx *sql.Tx) error {
		if err := d.resourceExists(ctx, tx, tenant, "sources", sourceName); err != nil {
			return err
		}

		ad := d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource("sources").WithPermission("sources.data.write").WithName(sourceName)
		allowed := d.authorizer.Check(ctx, tx, d.arg, ad)
		if !allowed {
			return errors.New("unauthorized")
		}

		sourceID, err := d.lookupID(ctx, tx, tenant, "sources", sourceName)
		if err != nil {
			return fmt.Errorf("lookup source %s: %w", sourceName, err)
		}

		bs, err := json.Marshal(data)
		if err != nil {
			return err
		}

		return d.upsertRel(ctx, tx, "sources_data", []string{"source_id", "path", "data"}, []string{"source_id", "path"}, sourceID, path, bs)
	}
}

func (d *Database) SourcesDataDelete(ctx context.Context, sourceName, path string, principal, tenant string) error {
	path = filepath.ToSlash(path)
	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.resourceExists(ctx, tx, tenant, "sources", sourceName); err != nil {
			return err
		}

		ad := d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource("sources").WithPermission("sources.data.write").WithName(sourceName)
		expr, err := d.authorizer.Partial(ctx, ad, nil)
		if err != nil {
			return err
		}

		conditions, args := expr.SQL(d.arg, []any{sourceName, path})

		args[0], err = d.lookupID(ctx, tx, tenant, "sources", sourceName)
		if err != nil {
			return fmt.Errorf("lookup source name %s: %w", sourceName, err)
		}

		_, err = tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM sources_data WHERE source_id = %s AND path = %s AND (`+conditions+")", d.arg(0), d.arg(1)), args...)
		return err
	})
}

// LoadConfig loads the configuration from the configuration file into the database.
// Env vars for values are getting resolved at this point. We don't store "${ADMIN_TOKEN}"
// in the DB, but lookup the current field. Failing lookups are treated as errors!
// Secrets are the exception: they are stored as-is, so if their value refers to an
// env var, it's replaced on use.
func (d *Database) LoadConfig(ctx context.Context, bar *progress.Bar, principal, tenant string, root *config.Root) error {
	bar.AddMax(len(root.Sources) + len(root.Stacks) + len(root.Secrets) + len(root.Tokens))

	// Secrets have env lookups done on access, without the secret value persisted in the databse.
	for _, secret := range root.SortedSecrets() {
		if root.Database != nil && root.Database.SQL != nil && root.Database.SQL.Credentials != nil {
			// check if this secret is used for the database, omit it if true
			if secret.Ref().Equal(root.Database.SQL.Credentials) {
				continue
			}
		}
		if err := d.UpsertSecret(ctx, principal, tenant, secret); err != nil {
			return fmt.Errorf("upsert secret %q failed: %w", secret.Name, err)
		}
		bar.Add(1)
	}

	sources, err := root.TopologicalSortedSources()
	if err != nil {
		return err
	}

	for _, src := range sources {
		for i, ds := range src.Datasources {
			if ds.Config != nil {
				replaced := make(map[string]any, len(ds.Config))
				for k, v := range ds.Config {
					switch v0 := v.(type) {
					case string:
						v = os.ExpandEnv(v0)
					default:
						v = v0
					}
					replaced[k] = v
				}
				src.Datasources[i].Config = replaced
			}
		}
		if err := d.UpsertSource(ctx, principal, tenant, src); err != nil {
			return fmt.Errorf("upsert source %q failed: %w", src.Name, err)
		}
		bar.Add(1)
	}

	for _, b := range root.SortedBundles() {
		if err := d.UpsertBundle(ctx, principal, tenant, b); err != nil {
			return fmt.Errorf("upsert bundle %q failed: %w", b.Name, err)
		}
		bar.Add(1)
	}

	for _, stack := range root.SortedStacks() {
		if err := d.UpsertStack(ctx, principal, tenant, stack); err != nil {
			return fmt.Errorf("upsert stack %q failed: %w", stack.Name, err)
		}
		bar.Add(1)
	}
	for _, token := range root.Tokens {
		if token.APIKey == "" {
			return fmt.Errorf("token %q: no API key", token.Name)
		}
		token.APIKey = os.ExpandEnv(token.APIKey)
		if token.APIKey == "" {
			return fmt.Errorf("token %q: no API key (after env expansion)", token.Name)
		}
		if err := d.UpsertToken(ctx, principal, tenant, token); err != nil {
			return fmt.Errorf("upsert token %q failed: %w", token.Name, err)
		}
		bar.Add(1)
	}

	return nil
}

func (d *Database) GetBundle(ctx context.Context, principal, tenant, name string) (*config.Bundle, error) {
	bundles, _, err := d.ListBundles(ctx, principal, tenant, ListOptions{name: name})
	if err != nil {
		return nil, err
	}

	if len(bundles) == 0 {
		return nil, ErrNotFound
	}

	return bundles[0], nil
}

func (d *Database) DeleteBundle(ctx context.Context, principal, tenant, name string) error {
	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.prepareDelete(ctx, tx, principal, tenant, "bundles", name, "bundles.manage"); err != nil {
			return err
		}
		id, err := d.lookupID(ctx, tx, tenant, "bundles", name)
		if err != nil {
			return fmt.Errorf("lookup bundle %s: %w", name, err)
		}
		if err := d.delete(ctx, tx, "bundles_secrets", "bundle_id", id); err != nil {
			return err
		}
		if err := d.delete(ctx, tx, "bundles_requirements", "bundle_id", id); err != nil {
			return err
		}
		return d.delete(ctx, tx, "bundles", "id", id)
	})
}

func (d *Database) ListBundles(ctx context.Context, principal, tenant string, opts ListOptions) ([]*config.Bundle, string, error) {
	return tx3(ctx, d, func(txn *sql.Tx) ([]*config.Bundle, string, error) {
		if err := d.applyFollowerRead(ctx, txn, opts.Stale); err != nil {
			return nil, "", err
		}

		ad := d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource("bundles").WithPermission("bundles.view")

		expr, err := d.authorizer.Partial(ctx, ad, map[string]ext_authz.SQLColumnRef{
			"input.name": {Table: "bundles", Column: "name"},
		})
		if err != nil {
			return nil, "", err
		}

		conditions, args := expr.SQL(d.arg, nil)

		// Building the query, we'll first deal with the `bundles` table:
		// 1. apply conditions
		// 2. deal with pagination
		// and _then_ join whatever extra information we need
		bundles := `SELECT
		bundles.id,
		bundles.name,
		bundles.labels,
		bundles.revision,
		bundles.s3url,
		bundles.s3region,
		bundles.s3bucket,
		bundles.s3key,
		bundles.gcp_project,
		bundles.gcp_object,
		bundles.azure_account_url,
		bundles.azure_container,
		bundles.azure_path,
		bundles.filepath,
		bundles.excluded,
		bundles.rebuild_interval,
		bundles.options
FROM bundles
JOIN tenants ON bundles.tenant_id = tenants.id
WHERE (` + conditions + ") AND tenants.name = " + d.arg(len(args))
		args = append(args, tenant)

		if opts.name != "" {
			bundles += fmt.Sprintf(" AND (bundles.name = %s)", d.arg(len(args)))
			args = append(args, opts.name)
		}

		if after := opts.cursor(); after > 0 {
			bundles += fmt.Sprintf(" AND (bundles.id > %s)", d.arg(len(args)))
			args = append(args, after)
		}
		bundles += " ORDER BY bundles.id"
		if opts.Limit > 0 {
			bundles += " LIMIT " + d.arg(len(args))
			args = append(args, opts.Limit)
		}

		query := fmt.Sprintf(`SELECT
		bundles.*,
		secrets.name AS secret_name,
		secrets.value AS secret_value,
		sources.name AS req_src,
		bundles_requirements.path AS req_path,
		bundles_requirements.prefix AS req_prefix,
		bundles_requirements.options AS req_options,
		bundles_requirements.gitcommit AS req_commit
FROM (%s) AS bundles
LEFT JOIN
    bundles_secrets ON bundles.id = bundles_secrets.bundle_id
LEFT JOIN
    secrets ON bundles_secrets.secret_id = secrets.id
LEFT JOIN
	bundles_requirements ON bundles.id = bundles_requirements.bundle_id
LEFT JOIN
    sources ON bundles_requirements.source_id = sources.id
ORDER BY bundles.id, sources.name, bundles_requirements.path, bundles_requirements.prefix, secrets.name
`, bundles)

		rows, err := txn.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, "", err
		}
		defer rows.Close()

		type bundleRow struct {
			id                                         int64
			bundleName                                 string
			labels                                     *string
			revision                                   *string
			s3url, s3region, s3bucket, s3key           *string // S3 object storage
			gcpProject, gcpObject                      *string // GCP object storage
			azureAccountURL, azureContainer, azurePath *string // Azure object storage
			filepath                                   *string // File system storage
			excluded                                   *string
			interval                                   *string
			options                                    *string
			secretName, secretValue                    *string
			reqSrc, reqCommit                          *string
			reqPath, reqPrefix                         sql.Null[string]
			reqOpts                                    sql.Null[string] // JSON
		}
		bundleMap := make(map[string]*config.Bundle)
		idMap := make(map[string]int64)
		var lastId int64

		for rows.Next() {
			var row bundleRow
			if err := rows.Scan(&row.id, &row.bundleName, &row.labels, &row.revision,
				&row.s3url, &row.s3region, &row.s3bucket, &row.s3key, // S3
				&row.gcpProject, &row.gcpObject, // GCP
				&row.azureAccountURL, &row.azureContainer, &row.azurePath, // Azure
				&row.filepath,
				&row.excluded,
				&row.interval,
				&row.options,
				&row.secretName, &row.secretValue,
				&row.reqSrc,
				&row.reqPath, &row.reqPrefix,
				&row.reqOpts,
				&row.reqCommit); err != nil {
				return nil, "", err
			}

			var s *config.Secret
			if row.secretName != nil {
				s = &config.Secret{Name: *row.secretName}
				if err := json.Unmarshal([]byte(*row.secretValue), &s.Value); err != nil {
					return nil, "", err
				}
			}

			bundle, exists := bundleMap[row.bundleName]
			if !exists {
				bundle = &config.Bundle{
					Name: row.bundleName,
				}

				if row.labels != nil {
					if err := json.Unmarshal([]byte(*row.labels), &bundle.Labels); err != nil {
						return nil, "", fmt.Errorf("failed to unmarshal labels for %q: %w", bundle.Name, err)
					}
				}
				if row.revision != nil {
					bundle.Revision = *row.revision
				}
				if row.options != nil {
					if err := json.Unmarshal([]byte(*row.options), &bundle.Options); err != nil {
						return nil, "", fmt.Errorf("failed to unmarshal options for %q: %w", bundle.Name, err)
					}
				}

				bundleMap[row.bundleName] = bundle
				idMap[row.bundleName] = row.id

				if row.s3region != nil && row.s3bucket != nil && row.s3key != nil {
					bundle.ObjectStorage.AmazonS3 = &config.AmazonS3{
						Region: *row.s3region,
						Bucket: *row.s3bucket,
						Key:    *row.s3key,
					}
					if row.s3url != nil {
						bundle.ObjectStorage.AmazonS3.URL = *row.s3url
					}

					if s != nil {
						bundle.ObjectStorage.AmazonS3.Credentials = s.Ref()
					}

				} else if row.gcpProject != nil && row.s3bucket != nil && row.gcpObject != nil {
					bundle.ObjectStorage.GCPCloudStorage = &config.GCPCloudStorage{
						Project: *row.gcpProject,
						Bucket:  *row.s3bucket,
						Object:  *row.gcpObject,
					}

					if s != nil {
						bundle.ObjectStorage.GCPCloudStorage.Credentials = s.Ref()
					}

				} else if row.azureAccountURL != nil && row.azureContainer != nil && row.azurePath != nil {
					bundle.ObjectStorage.AzureBlobStorage = &config.AzureBlobStorage{
						AccountURL: *row.azureAccountURL,
						Container:  *row.azureContainer,
						Path:       *row.azurePath,
					}

					if s != nil {
						bundle.ObjectStorage.AzureBlobStorage.Credentials = s.Ref()
					}

				} else if row.filepath != nil {
					bundle.ObjectStorage.FileSystemStorage = &config.FileSystemStorage{
						Path: *row.filepath,
					}
				}

				if row.excluded != nil {
					if err := json.Unmarshal([]byte(*row.excluded), &bundle.ExcludedFiles); err != nil {
						return nil, "", fmt.Errorf("failed to unmarshal excluded files for %q: %w", bundle.Name, err)
					}
				}

				if row.interval != nil {
					dur, err := time.ParseDuration(*row.interval)
					if err != nil {
						return nil, "", fmt.Errorf("invalid duration %s: %w", *row.interval, err)
					}
					bundle.Interval = config.Duration(dur)
				}
			}

			if row.reqSrc != nil {
				var automount *bool
				if row.reqOpts.Valid {
					var m map[string]any
					if err := json.Unmarshal([]byte(row.reqOpts.V), &m); err != nil {
						return nil, "", fmt.Errorf("failed to unmarshal options for requirement %s of bundle %s: %w", *row.reqSrc, bundle.Name, err)
					}
					if am, ok := m["automount"]; ok {
						if am, ok := am.(bool); ok {
							automount = &am
							delete(m, "automount")
						}
					}
					if len(m) > 0 {
						return nil, "", fmt.Errorf("unknown options for requirement %s of bundle %s: %v", *row.reqSrc, bundle.Name, m)
					}

				}
				bundle.Requirements = append(bundle.Requirements, config.Requirement{
					Source:    row.reqSrc,
					Git:       config.GitRequirement{Commit: row.reqCommit},
					Path:      row.reqPath.V, // if null, use ""
					Prefix:    row.reqPrefix.V,
					AutoMount: automount,
				})
			}

			if row.id > lastId {
				lastId = row.id
			}
		}
		if err := rows.Err(); err != nil {
			return nil, "", err
		}

		sl := slices.Collect(maps.Values(bundleMap))
		sort.Slice(sl, func(i, j int) bool {
			return idMap[sl[i].Name] < idMap[sl[j].Name]
		})

		var nextCursor string
		if opts.Limit > 0 && len(sl) == opts.Limit {
			nextCursor = encodeCursor(lastId)
		}

		return sl, nextCursor, nil
	})
}

func (d *Database) GetSource(ctx context.Context, principal, tenant, name string) (*config.Source, error) {
	sources, _, err := d.ListSources(ctx, principal, tenant, ListOptions{name: name})
	if err != nil {
		return nil, err
	}

	if len(sources) == 0 {
		return nil, ErrNotFound
	}

	return sources[0], nil
}

func (d *Database) DeleteSource(ctx context.Context, principal, tenant, name string) error {
	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.prepareDelete(ctx, tx, principal, tenant, "sources", name, "sources.manage"); err != nil {
			return err
		}
		id, err := d.lookupID(ctx, tx, tenant, "sources", name)
		if err != nil {
			return fmt.Errorf("lookup source %s: %w", name, err)
		}

		// NB(sr): We do not clean out stacks_requirements and bundles_requirements:
		// that'll ensure that only unused sources can be deleted.
		if err := d.delete(ctx, tx, "sources_datasources", "source_id", id); err != nil {
			return err
		}
		if err := d.delete(ctx, tx, "sources_providers", "source_id", id); err != nil {
			return err
		}
		if err := d.delete(ctx, tx, "sources_secrets", "source_id", id); err != nil {
			return err
		}
		if err := d.delete(ctx, tx, "sources_requirements", "source_id", id); err != nil {
			return err
		}
		if err := d.delete(ctx, tx, "sources_data", "source_id", id); err != nil {
			return err
		}
		return d.delete(ctx, tx, "sources", "id", id)
	})
}

// ListSources returns a list of sources in the database. Note it does not return the source data.
func (d *Database) ListSources(ctx context.Context, principal, tenant string, opts ListOptions) ([]*config.Source, string, error) {
	return tx3(ctx, d, func(txn *sql.Tx) ([]*config.Source, string, error) {
		if err := d.applyFollowerRead(ctx, txn, opts.Stale); err != nil {
			return nil, "", err
		}

		ad := d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource("sources").WithPermission("sources.view")
		expr, err := d.authorizer.Partial(ctx, ad, map[string]ext_authz.SQLColumnRef{
			"input.name": {Table: "sources", Column: "name"},
		})
		if err != nil {
			return nil, "", err
		}

		conditions, args := expr.SQL(d.arg, nil)

		sources := `SELECT
	sources.id,
	sources.name,
	sources.builtin,
	sources.repo,
	sources.ref,
	sources.gitcommit,
	sources.path,
	sources.git_depth,
	sources.git_included_files,
	sources.git_excluded_files,
	sources.git_credentials_name
FROM sources
JOIN tenants ON tenants.id = sources.tenant_id
WHERE (` + conditions + ") AND tenants.name = " + d.arg(len(args))
		args = append(args, tenant)

		if opts.name != "" {
			sources += fmt.Sprintf(" AND (sources.name = %s)", d.arg(len(args)))
			args = append(args, opts.name)
		}

		if after := opts.cursor(); after > 0 {
			sources += fmt.Sprintf(" AND (sources.id > %s)", d.arg(len(args)))
			args = append(args, after)
		}
		sources += " ORDER BY sources.id"
		if opts.Limit > 0 {
			sources += " LIMIT " + d.arg(len(args))
			args = append(args, opts.Limit)
		}

		query := fmt.Sprintf(`SELECT
	sources.*,
	secrets.name AS secret_name,
	sources_secrets.ref_type,
	secrets.value,
	required_sources.name,
	sources_requirements.gitcommit,
	sources_requirements.path,
	sources_requirements.prefix,
	sources_requirements.options
FROM (%s) AS sources
LEFT JOIN
	sources_secrets ON sources.id = sources_secrets.source_id
LEFT JOIN
	secrets ON sources_secrets.secret_id = secrets.id
LEFT JOIN
	sources_requirements ON sources.id = sources_requirements.source_id
LEFT JOIN
    sources AS required_sources ON required_sources.id = sources_requirements.requirement_id
WHERE (sources_secrets.ref_type = 'git_credentials' OR sources_secrets.ref_type IS NULL)
ORDER BY sources.id, required_sources.name, sources_requirements.path, sources_requirements.prefix, secrets.name
`, sources)

		rows, err := txn.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, "", err
		}
		defer rows.Close()

		type sourceRow struct {
			id                                               int64
			sourceName                                       string
			builtin                                          *string
			repo                                             string
			ref, gitCommit, path, includePaths, excludePaths *string
			gitDepth                                         sql.Null[int64]
			gitCredentialsName                               *string
			secretName, secretRefType, secretValue           *string
			requirementName, requirementCommit               *string
			reqPath, reqPrefix                               sql.Null[string]
			reqOpts                                          sql.Null[string] // JSON
		}

		srcMap := make(map[string]*config.Source)
		idMap := make(map[string]int64)
		var last int64

		for rows.Next() {
			var row sourceRow
			if err := rows.Scan(&row.id,
				&row.sourceName,
				&row.builtin,
				&row.repo,
				&row.ref,
				&row.gitCommit,
				&row.path,
				&row.gitDepth,
				&row.includePaths,
				&row.excludePaths,
				&row.gitCredentialsName,
				&row.secretName,
				&row.secretRefType,
				&row.secretValue,
				&row.requirementName,
				&row.requirementCommit,
				&row.reqPath,
				&row.reqPrefix,
				&row.reqOpts,
			); err != nil {
				return nil, "", err
			}

			src, exists := srcMap[row.sourceName]
			if !exists {
				src = &config.Source{
					ID:      row.id,
					Name:    row.sourceName,
					Builtin: row.builtin,
					Git: config.Git{
						Repo: row.repo,
					},
				}
				srcMap[row.sourceName] = src
				idMap[row.sourceName] = row.id

				if row.ref != nil {
					src.Git.Reference = row.ref
				}
				if row.gitCommit != nil {
					src.Git.Commit = row.gitCommit
				}
				if row.path != nil {
					src.Git.Path = row.path
				}
				src.Git.Depth = int(row.gitDepth.V)
				if row.includePaths != nil {
					if err := json.Unmarshal([]byte(*row.includePaths), &src.Git.IncludedFiles); err != nil {
						return nil, "", fmt.Errorf("failed to unmarshal include paths for %q: %w", src.Name, err)
					}
				}
				if row.excludePaths != nil {
					if err := json.Unmarshal([]byte(*row.excludePaths), &src.Git.ExcludedFiles); err != nil {
						return nil, "", fmt.Errorf("failed to unmarshal exclude paths for %q: %w", src.Name, err)
					}
				}
			}

			if row.secretRefType != nil && *row.secretRefType == "git_credentials" && row.secretName != nil {
				s := config.Secret{Name: *row.secretName}
				if row.secretValue != nil {
					if err := json.Unmarshal([]byte(*row.secretValue), &s.Value); err != nil {
						return nil, "", err
					}
				}
				src.Git.Credentials = s.Ref()
			} else if row.gitCredentialsName != nil {
				s := config.Secret{Name: *row.gitCredentialsName}
				src.Git.Credentials = s.Ref()
			}

			if row.requirementName != nil {
				var automount *bool
				if row.reqOpts.Valid {
					var m map[string]any
					if err := json.Unmarshal([]byte(row.reqOpts.V), &m); err != nil {
						return nil, "", fmt.Errorf("failed to unmarshal options for requirement %s of source %s: %w", *row.requirementName, row.sourceName, err)
					}
					if am, ok := m["automount"]; ok {
						if am, ok := am.(bool); ok {
							automount = &am
							delete(m, "automount")
						}
					}
					if len(m) > 0 {
						return nil, "", fmt.Errorf("unknown options for requirement %s of source %s: %v", *row.requirementName, row.sourceName, m)
					}

				}
				src.Requirements = append(src.Requirements, config.Requirement{
					Source:    row.requirementName,
					Git:       config.GitRequirement{Commit: row.requirementCommit},
					Path:      row.reqPath.V,
					Prefix:    row.reqPrefix.V,
					AutoMount: automount,
				})
			}

			if row.id > last {
				last = row.id
			}
		}
		if err := rows.Err(); err != nil {
			return nil, "", err
		}

		// Load datasources for the sources selected above, matched by source id.

		if len(idMap) > 0 {
			dsArgs := make([]any, 0, len(idMap))
			byID := make(map[int64]*config.Source, len(idMap))
			for name, id := range idMap {
				dsArgs = append(dsArgs, id)
				byID[id] = srcMap[name]
			}

			rows2, err := txn.QueryContext(ctx, `SELECT
		sources_datasources.name,
		sources_datasources.source_id,
		sources_datasources.path,
		sources_datasources.type,
		sources_datasources.config,
		sources_datasources.transform_query,
		sources_datasources.credentials_name,
	    secrets.name,
	    secrets.value AS secret_value
	FROM
		sources_datasources
	LEFT JOIN
		secrets ON sources_datasources.secret_id = secrets.id
	WHERE sources_datasources.source_id IN (`+strings.Join(d.args(len(dsArgs)), ", ")+`)
	`, dsArgs...)
			if err != nil {
				return nil, "", err
			}

			defer rows2.Close()

			for rows2.Next() {
				var sourceID int64
				var name, path, type_, configuration, transformQuery string
				var credentialsName, secretName, secretValue sql.NullString
				if err := rows2.Scan(&name, &sourceID, &path, &type_, &configuration, &transformQuery, &credentialsName, &secretName, &secretValue); err != nil {
					return nil, "", err
				}

				datasource := config.Datasource{
					Name:           name,
					Type:           type_,
					Path:           path,
					TransformQuery: transformQuery,
				}

				if err := json.Unmarshal([]byte(configuration), &datasource.Config); err != nil {
					return nil, "", err
				}

				if secretName.Valid && secretValue.Valid {
					s := config.Secret{Name: secretName.String}
					if err := json.Unmarshal([]byte(secretValue.String), &s.Value); err != nil {
						return nil, "", err
					}
					datasource.Credentials = s.Ref()
				} else if credentialsName.Valid {
					// Secret not in DB but credential name preserved — will be resolved by secret provider at sync time
					s := config.Secret{Name: credentialsName.String}
					datasource.Credentials = s.Ref()
				}

				if src, ok := byID[sourceID]; ok {
					src.Datasources = append(src.Datasources, datasource)
				}
			}
			if err := rows2.Err(); err != nil {
				return nil, "", err
			}

			rows3, err := txn.QueryContext(ctx, `SELECT
		sources_providers.source_id,
		sources_providers.name,
		sources_providers.type,
		sources_providers.path,
		sources_providers.config
	FROM
		sources_providers
	WHERE sources_providers.source_id IN (`+strings.Join(d.args(len(dsArgs)), ", ")+`)
	ORDER BY sources_providers.source_id, sources_providers.name
	`, dsArgs...)
			if err != nil {
				return nil, "", err
			}

			defer rows3.Close()

			for rows3.Next() {
				var sourceID int64
				var p config.Provider
				var configuration string
				if err := rows3.Scan(&sourceID, &p.Name, &p.Type, &p.Path, &configuration); err != nil {
					return nil, "", err
				}
				if err := json.Unmarshal([]byte(configuration), &p.Config); err != nil {
					return nil, "", fmt.Errorf("provider %s: %w", p.Name, err)
				}
				if src, ok := byID[sourceID]; ok {
					src.Providers = append(src.Providers, p)
				}
			}
			if err := rows3.Err(); err != nil {
				return nil, "", err
			}
		}

		sl := slices.Collect(maps.Values(srcMap))
		sort.Slice(sl, func(i, j int) bool {
			return idMap[sl[i].Name] < idMap[sl[j].Name]
		})

		var nextCursor string
		if opts.Limit > 0 && len(sl) == opts.Limit {
			cursor := strconv.FormatInt(last, 10)
			nextCursor = base64.URLEncoding.EncodeToString([]byte(cursor))
		}

		return sl, nextCursor, nil
	})
}

func (d *Database) GetSecret(ctx context.Context, principal, tenant, name string) (*config.SecretRef, error) {
	secrets, _, err := d.ListSecrets(ctx, principal, tenant, ListOptions{name: name})
	if err != nil {
		return nil, err
	}

	if len(secrets) == 0 {
		return nil, ErrNotFound
	}

	return secrets[0], nil
}

func (d *Database) DeleteSecret(ctx context.Context, principal, tenant, name string) error {
	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.prepareDelete(ctx, tx, principal, tenant, "secrets", name, "secrets.manage"); err != nil {
			return err
		}

		id, err := d.lookupID(ctx, tx, tenant, "secrets", name)
		if err != nil {
			return fmt.Errorf("lookup secret %s: %w", name, err)
		}
		return d.delete(ctx, tx, "secrets", "id", id)
	})
}

// SecretInUse reports whether any source, source datasource or bundle references the secret.
// It is a read-only pre-check; DeleteSecret still enforces the references.
func (d *Database) SecretInUse(ctx context.Context, principal, tenant, name string) (bool, error) {
	var inUse bool
	err := tx1(ctx, d, func(tx *sql.Tx) error {
		ad := d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource("secrets").WithPermission("secrets.view").WithName(name)
		if !d.authorizer.Check(ctx, tx, d.arg, ad) {
			return ErrNotAuthorized
		}
		if err := d.resourceExists(ctx, tx, tenant, "secrets", name); err != nil {
			return err
		}

		id, err := d.lookupID(ctx, tx, tenant, "secrets", name)
		if err != nil {
			return fmt.Errorf("lookup secret %s: %w", name, err)
		}
		for _, table := range []string{"sources_secrets", "sources_datasources", "bundles_secrets"} {
			var exists any
			err := tx.QueryRowContext(ctx, fmt.Sprintf("SELECT 1 FROM %s WHERE secret_id = %s LIMIT 1", table, d.arg(0)), id).Scan(&exists)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			inUse = true
			return nil
		}
		return nil
	})
	return inUse, err
}

func (d *Database) listSecretInfos(ctx context.Context, principal, tenant string, opts ListOptions) ([]*config.SecretInfo, string, error) {
	return tx3(ctx, d, func(txn *sql.Tx) ([]*config.SecretInfo, string, error) {

		ad := d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource("secrets").WithPermission("secrets.view")
		expr, err := d.authorizer.Partial(ctx, ad, map[string]ext_authz.SQLColumnRef{
			"input.name": {Table: "secrets", Column: "name"},
		})
		if err != nil {
			return nil, "", err
		}

		conditions, args := expr.SQL(d.arg, nil)
		query := `SELECT
        secrets.id,
        secrets.name,
        secrets.type,
        secrets.metadata
    FROM
        secrets
    JOIN tenants ON secrets.tenant_id = tenants.id
    WHERE (` + conditions + ") AND tenants.name = " + d.arg(len(args))
		args = append(args, tenant)

		if opts.name != "" {
			query += fmt.Sprintf(" AND (secrets.name = %s)", d.arg(len(args)))
			args = append(args, opts.name)
		}

		if after := opts.cursor(); after > 0 {
			query += fmt.Sprintf(" AND (secrets.id > %s)", d.arg(len(args)))
			args = append(args, after)
		}
		query += " ORDER BY secrets.id"
		if opts.Limit > 0 {
			query += " LIMIT " + d.arg(len(args))
			args = append(args, opts.Limit)
		}

		rows, err := txn.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, "", err
		}
		defer rows.Close()

		type secretRow struct {
			id       int64
			name     string
			typ      sql.NullString
			metadata sql.NullString
		}

		var sl []*config.SecretInfo
		var lastId int64
		for rows.Next() {
			var row secretRow
			if err := rows.Scan(&row.id, &row.name, &row.typ, &row.metadata); err != nil {
				return nil, "", err
			}
			if row.id > lastId {
				lastId = row.id
			}
			info := &config.SecretInfo{Name: row.name, Type: row.typ.String}
			if row.metadata.Valid && row.metadata.String != "" {
				if err := json.Unmarshal([]byte(row.metadata.String), &info.Metadata); err != nil {
					return nil, "", fmt.Errorf("secret %s: invalid metadata: %w", row.name, err)
				}
			}
			sl = append(sl, info)
		}
		if err := rows.Err(); err != nil {
			return nil, "", err
		}

		var nextCursor string
		if opts.Limit > 0 && len(sl) == opts.Limit {
			nextCursor = encodeCursor(lastId)
		}
		return sl, nextCursor, nil
	})
}

// ListSecretInfos lists the secrets of a tenant with their type and metadata, never their value.
func (d *Database) ListSecretInfos(ctx context.Context, principal, tenant string, opts ListOptions) ([]*config.SecretInfo, string, error) {
	return d.listSecretInfos(ctx, principal, tenant, opts)
}

// ListSecrets lists the names of the secrets of a tenant.
func (d *Database) ListSecrets(ctx context.Context, principal, tenant string, opts ListOptions) ([]*config.SecretRef, string, error) {
	infos, next, err := d.listSecretInfos(ctx, principal, tenant, opts)
	if err != nil {
		return nil, "", err
	}

	refs := make([]*config.SecretRef, len(infos))
	for i, info := range infos {
		refs[i] = &config.SecretRef{Name: info.Name}
	}
	return refs, next, nil
}

// GetSecretInfo retrieves a secret by name with its type and metadata, never its value.
func (d *Database) GetSecretInfo(ctx context.Context, principal, tenant, name string) (*config.SecretInfo, error) {
	infos, _, err := d.listSecretInfos(ctx, principal, tenant, ListOptions{name: name})
	if err != nil {
		return nil, err
	}

	if len(infos) == 0 {
		return nil, ErrNotFound
	}

	return infos[0], nil
}

// UpsertSecretInfo records a secret's name, type and metadata, leaving any stored value alone.
func (d *Database) UpsertSecretInfo(ctx context.Context, principal, tenant string, info *config.SecretInfo) error {
	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.prepareUpsert(ctx, tx, principal, tenant, "secrets", info.Name, "secrets.create", "secrets.manage"); err != nil {
			return err
		}

		var metadata any
		if len(info.Metadata) > 0 {
			bs, err := json.Marshal(info.Metadata)
			if err != nil {
				return err
			}
			metadata = string(bs)
		}

		_, err := d.upsert(ctx, tx, tenant, "secrets", []string{"name", "type", "metadata"}, []string{"name"}, info.Name, info.Type, metadata)
		return err
	})
}

func (d *Database) GetStack(ctx context.Context, principal, tenant, name string) (*config.Stack, error) {
	stacks, _, err := d.ListStacks(ctx, principal, tenant, ListOptions{name: name})
	if err != nil {
		return nil, err
	}

	if len(stacks) == 0 {
		return nil, ErrNotFound
	}

	return stacks[0], nil
}

func (d *Database) DeleteStack(ctx context.Context, principal, tenant, name string) error {
	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.prepareDelete(ctx, tx, principal, tenant, "stacks", name, "stacks.manage"); err != nil {
			return err
		}
		id, err := d.lookupID(ctx, tx, tenant, "stacks", name)
		if err != nil {
			return fmt.Errorf("lookup stack %s: %w", name, err)
		}

		if err := d.delete(ctx, tx, "stacks_requirements", "stack_id", id); err != nil {
			return err
		}
		return d.delete(ctx, tx, "stacks", "id", id)
	})
}

func (d *Database) ListStacks(ctx context.Context, principal, tenant string, opts ListOptions) ([]*config.Stack, string, error) {
	return tx3(ctx, d, func(txn *sql.Tx) ([]*config.Stack, string, error) {
		if err := d.applyFollowerRead(ctx, txn, opts.Stale); err != nil {
			return nil, "", err
		}

		ad := d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource("stacks").WithPermission("stacks.view")
		expr, err := d.authorizer.Partial(ctx, ad, map[string]ext_authz.SQLColumnRef{
			"input.name": {Table: "stacks", Column: "name"},
		})
		if err != nil {
			return nil, "", err
		}

		conditions, args := expr.SQL(d.arg, nil)

		stacks := `SELECT
	stacks.id,
	stacks.name,
	stacks.selector,
	stacks.exclude_selector
FROM stacks
JOIN tenants ON stacks.tenant_id = tenants.id
WHERE (` + conditions + ") AND tenants.name = " + d.arg(len(args))
		args = append(args, tenant)

		if opts.name != "" {
			stacks += fmt.Sprintf(" AND (stacks.name = %s)", d.arg(len(args)))
			args = append(args, opts.name)
		}

		if after := opts.cursor(); after > 0 {
			stacks += fmt.Sprintf(" AND (stacks.id > %s)", d.arg(len(args)))
			args = append(args, after)
		}
		stacks += " ORDER BY stacks.id"
		if opts.Limit > 0 {
			stacks += " LIMIT " + d.arg(len(args))
			args = append(args, opts.Limit)
		}

		query := fmt.Sprintf(`SELECT
    stacks.*,
	sources.name,
	stacks_requirements.gitcommit,
	stacks_requirements.path AS req_path,
	stacks_requirements.prefix AS req_prefix,
	stacks_requirements.options AS req_options
FROM (%s) AS stacks
LEFT JOIN
	stacks_requirements ON stacks.id = stacks_requirements.stack_id
LEFT JOIN
	sources ON sources.id = stacks_requirements.source_id
ORDER BY stacks.id, sources.name, stacks_requirements.path, stacks_requirements.prefix
`, stacks)
		rows, err := txn.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, "", err
		}
		defer rows.Close()

		type stackRow struct {
			id                       int64
			stackName                string
			selector                 string
			excludeSelector          *string
			sourceName, sourceCommit *string
			path, prefix             sql.Null[string]
			reqOpts                  sql.Null[string] // JSON
		}

		stacksMap := map[string]*config.Stack{}
		idMap := map[string]int64{}
		var lastId int64

		for rows.Next() {
			var row stackRow
			if err := rows.Scan(&row.id, &row.stackName, &row.selector, &row.excludeSelector, &row.sourceName, &row.sourceCommit, &row.path, &row.prefix, &row.reqOpts); err != nil {
				return nil, "", err
			}

			var selector config.Selector
			if err := json.Unmarshal([]byte(row.selector), &selector); err != nil {
				return nil, "", err
			}

			stack, ok := stacksMap[row.stackName]
			if !ok {
				stack = &config.Stack{
					Name:     row.stackName,
					Selector: selector,
				}
				if row.excludeSelector != nil {
					var excludeSelector config.Selector
					if err := json.Unmarshal([]byte(*row.excludeSelector), &excludeSelector); err != nil {
						return nil, "", err
					}
					stack.ExcludeSelector = &excludeSelector
				}
				stacksMap[row.stackName] = stack
				idMap[row.stackName] = row.id
			}

			if row.sourceName != nil {
				var automount *bool
				if row.reqOpts.Valid {
					var m map[string]any
					if err := json.Unmarshal([]byte(row.reqOpts.V), &m); err != nil {
						return nil, "", fmt.Errorf("failed to unmarshal options for requirement %s of stack %s: %w", *row.sourceName, row.stackName, err)
					}
					if am, ok := m["automount"]; ok {
						if am, ok := am.(bool); ok {
							automount = &am
							delete(m, "automount")
						}
					}
					if len(m) > 0 {
						return nil, "", fmt.Errorf("unknown options for requirement %s of stack %s: %v", *row.sourceName, row.stackName, m)
					}

				}
				stack.Requirements = append(stack.Requirements, config.Requirement{
					Source:    row.sourceName,
					Git:       config.GitRequirement{Commit: row.sourceCommit},
					Path:      row.path.V,
					Prefix:    row.prefix.V,
					AutoMount: automount,
				})
			}

			if row.id > lastId {
				lastId = row.id
			}
		}
		if err := rows.Err(); err != nil {
			return nil, "", err
		}

		sl := slices.Collect(maps.Values(stacksMap))
		sort.Slice(sl, func(i, j int) bool {
			return idMap[sl[i].Name] < idMap[sl[j].Name]
		})

		var nextCursor string
		if opts.Limit > 0 && len(sl) == opts.Limit {
			nextCursor = encodeCursor(lastId)
		}

		return sl, nextCursor, nil
	})
}

type Tenant struct {
	Name string `sql:"name"`
}

func (d *Database) Tenants(ctx context.Context) iter.Seq2[Tenant, error] {
	return sqlrange.QueryContext[Tenant](ctx, d.db, `SELECT name FROM tenants`)
}

type Data struct {
	Path string `sql:"path"`
	Data []byte `sql:"data"`
}

func (d *Database) QuerySourceID(ctx context.Context, tenant, sourceName string) (int64, error) {
	var id int64
	err := tx1(ctx, d, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx,
			fmt.Sprintf("SELECT sources.id FROM sources JOIN tenants ON tenants.id = sources.tenant_id WHERE sources.name = %s AND tenants.name = %s", d.arg(0), d.arg(1)),
			sourceName,
			tenant,
		).Scan(&id)
	})
	return id, err
}

func (d *Database) QuerySourceData(sourceID int64, sourceName string) func(context.Context) iter.Seq2[Data, error] {
	return func(ctx context.Context) iter.Seq2[Data, error] {
		return sqlrange.QueryContext[Data](ctx, d.db, `SELECT path, data FROM sources_data WHERE source_id = `+d.arg(0), sourceID)
	}
}

func (d *Database) UpsertBundle(ctx context.Context, principal, tenant string, bundle *config.Bundle) error {
	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.prepareUpsert(ctx, tx, principal, tenant, "bundles", bundle.Name, "bundles.create", "bundles.manage"); err != nil {
			return err
		}

		var s3url, s3region, s3bucket, s3key, gcpProject, gcpObject, azureAccountURL, azureContainer, azurePath, filepath *string
		if bundle.ObjectStorage.AmazonS3 != nil {
			s3url = &bundle.ObjectStorage.AmazonS3.URL
			s3region = &bundle.ObjectStorage.AmazonS3.Region
			s3bucket = &bundle.ObjectStorage.AmazonS3.Bucket
			s3key = &bundle.ObjectStorage.AmazonS3.Key
		}
		if bundle.ObjectStorage.GCPCloudStorage != nil {
			gcpProject = &bundle.ObjectStorage.GCPCloudStorage.Project
			s3bucket = &bundle.ObjectStorage.GCPCloudStorage.Bucket
			gcpObject = &bundle.ObjectStorage.GCPCloudStorage.Object
		}
		if bundle.ObjectStorage.AzureBlobStorage != nil {
			azureAccountURL = &bundle.ObjectStorage.AzureBlobStorage.AccountURL
			azureContainer = &bundle.ObjectStorage.AzureBlobStorage.Container
			azurePath = &bundle.ObjectStorage.AzureBlobStorage.Path
		}
		if bundle.ObjectStorage.FileSystemStorage != nil {
			filepath = &bundle.ObjectStorage.FileSystemStorage.Path
		}

		labels, err := json.Marshal(bundle.Labels)
		if err != nil {
			return err
		}

		excluded, err := json.Marshal(bundle.ExcludedFiles)
		if err != nil {
			return err
		}
		var options []byte
		if !bundle.Options.Empty() {
			options, err = json.Marshal(bundle.Options)
			if err != nil {
				return err
			}
		}

		id, err := d.upsert(ctx, tx, tenant, "bundles", []string{"name", "labels", "revision",
			"s3url", "s3region", "s3bucket", "s3key",
			"gcp_project", "gcp_object",
			"azure_account_url", "azure_container", "azure_path",
			"filepath", "excluded",
			"rebuild_interval", "options"}, []string{"name"},
			bundle.Name, string(labels), bundle.Revision,
			s3url, s3region, s3bucket, s3key,
			gcpProject, gcpObject,
			azureAccountURL, azureContainer, azurePath,
			filepath, string(excluded), bundle.Interval.String(),
			options)
		if err != nil {
			return err
		}

		var secretIDs []int
		if bundle.ObjectStorage.AmazonS3 != nil {
			if cred := bundle.ObjectStorage.AmazonS3.Credentials; cred != nil {
				secretID, err := d.lookupID(ctx, tx, tenant, "secrets", cred.Name)
				if err != nil {
					return fmt.Errorf("lookup id of secret %s: %w", cred.Name, err)
				}
				if err := d.upsertRel(ctx, tx, "bundles_secrets", []string{"bundle_id", "secret_id", "ref_type"}, []string{"bundle_id", "secret_id"},
					id, secretID, "aws"); err != nil {
					return fmt.Errorf("table bundles_secrets: %w", err)
				}
				secretIDs = append(secretIDs, secretID)
			}
		}

		if bundle.ObjectStorage.GCPCloudStorage != nil {
			if cred := bundle.ObjectStorage.GCPCloudStorage.Credentials; cred != nil {
				secretID, err := d.lookupID(ctx, tx, tenant, "secrets", cred.Name)
				if err != nil {
					return fmt.Errorf("lookup id of secret %s: %w", cred.Name, err)
				}
				if err := d.upsertRel(ctx, tx, "bundles_secrets", []string{"bundle_id", "secret_id", "ref_type"}, []string{"bundle_id", "secret_id"},
					id, secretID, "gcp"); err != nil {
					return fmt.Errorf("table bundles_secrets: %w", err)
				}
				secretIDs = append(secretIDs, secretID)
			}
		}

		if bundle.ObjectStorage.AzureBlobStorage != nil {
			if cred := bundle.ObjectStorage.AzureBlobStorage.Credentials; cred != nil {
				secretID, err := d.lookupID(ctx, tx, tenant, "secrets", cred.Name)
				if err != nil {
					return fmt.Errorf("lookup id of secret %s: %w", cred.Name, err)
				}
				if err := d.upsertRel(ctx, tx, "bundles_secrets", []string{"bundle_id", "secret_id", "ref_type"}, []string{"bundle_id", "secret_id"},
					id, secretID, "azure"); err != nil {
					return fmt.Errorf("table bundles_secrets: %w", err)
				}
				secretIDs = append(secretIDs, secretID)
			}
		}

		if err := d.deleteNotIn(ctx, tx, "bundles_secrets", "bundle_id", id, "secret_id", secretIDs); err != nil {
			return fmt.Errorf("delete stale bundle secrets: %w", err)
		}

		sources := make([]int, 0, len(bundle.Requirements))
		for _, req := range bundle.Requirements {
			if req.Source != nil {
				reqID, err := d.lookupRequiredID(ctx, tx, tenant, "sources", *req.Source)
				if err != nil {
					return fmt.Errorf("lookup id of requirement source %s: %w", *req.Source, err)
				}
				var opts sql.Null[string]
				var m map[string]any
				if req.AutoMount != nil {
					m = map[string]any{"automount": *req.AutoMount}
				}
				if len(m) > 0 {
					opts0, err := json.Marshal(m)
					if err != nil {
						return err
					}
					opts.V, opts.Valid = string(opts0), true
				}
				if err := d.upsertRel(ctx, tx, "bundles_requirements", []string{"bundle_id", "source_id", "gitcommit", "path", "prefix", "options"}, []string{"bundle_id", "source_id"},
					id, reqID, req.Git.Commit, req.Path, req.Prefix, opts); err != nil {
					return fmt.Errorf("table bundles_requirements: %w", err)
				}
				sources = append(sources, reqID)
			}
		}
		if bundle.Requirements != nil {
			if err := d.deleteNotIn(ctx, tx, "bundles_requirements", "bundle_id", id, "source_id", sources); err != nil {
				return fmt.Errorf("table bundles_requirements (delete): %w", err)
			}
		}

		return nil
	})
}

func (d *Database) UpsertSource(ctx context.Context, principal, tenant string, source *config.Source) error {
	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.prepareUpsert(ctx, tx, principal, tenant, "sources", source.Name, "sources.create", "sources.manage"); err != nil {
			return err
		}

		includedFiles, err := json.Marshal(source.Git.IncludedFiles)
		if err != nil {
			return err
		}

		excludedFiles, err := json.Marshal(source.Git.ExcludedFiles)
		if err != nil {
			return err
		}

		var gitCredentialsName *string
		if source.Git.Credentials != nil {
			gitCredentialsName = &source.Git.Credentials.Name
		}

		id, err := d.upsert(ctx, tx, tenant, "sources", []string{"name", "builtin", "repo", "ref", "gitcommit", "path", "git_depth", "git_included_files", "git_excluded_files", "git_credentials_name"}, []string{"name"},
			source.Name, source.Builtin, source.Git.Repo, source.Git.Reference, source.Git.Commit, source.Git.Path, source.Git.Depth, string(includedFiles), string(excludedFiles), gitCredentialsName)
		if err != nil {
			return err
		}

		var secretIDs []int
		if source.Git.Credentials != nil {
			secretID, err := d.lookupID(ctx, tx, tenant, "secrets", source.Git.Credentials.Name)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("lookup id of secret %s: %w", source.Git.Credentials.Name, err)
			}
			if err == nil {
				if err := d.upsertRel(ctx, tx, "sources_secrets", []string{"source_id", "secret_id", "ref_type"}, []string{"source_id", "secret_id"},
					id, secretID, "git_credentials"); err != nil {
					return fmt.Errorf("upsert of secret link %s: %w", source.Git.Credentials.Name, err)
				}
				secretIDs = append(secretIDs, secretID)
			}
			// If secret not found in DB (sql.ErrNoRows), skip — it will be resolved by the secret provider at sync time
		}
		if err := d.deleteNotIn(ctx, tx, "sources_secrets", "source_id", id, "secret_id", secretIDs); err != nil {
			return fmt.Errorf("delete stale source secrets: %w", err)
		}

		// Upsert data sources
		for _, datasource := range source.Datasources {
			bs, err := json.Marshal(datasource.Config)
			if err != nil {
				return err
			}

			var secret sql.NullInt64
			var credentialsName sql.NullString
			if datasource.Credentials != nil {
				credentialsName.String, credentialsName.Valid = datasource.Credentials.Name, true
				secretID, err := d.lookupID(ctx, tx, tenant, "secrets", datasource.Credentials.Name)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("lookup id of secret %s: %w", datasource.Credentials.Name, err)
				}
				if err == nil {
					secret.Int64, secret.Valid = int64(secretID), true
				}
				// If secret not found in DB (sql.ErrNoRows), skip — it will be resolved by the secret provider at sync time
			}
			if err := d.upsertRel(ctx, tx, "sources_datasources", []string{"source_id", "name", "type", "path", "config", "transform_query", "secret_id", "credentials_name"},
				[]string{"source_id", "name"},
				id, datasource.Name, datasource.Type, datasource.Path, string(bs), datasource.TransformQuery, secret, credentialsName); err != nil {
				return fmt.Errorf("upsert of datasource link %s: %w", datasource.Name, err)
			}
		}

		// Replace the source's provider entries with the given ones. As with
		// requirements, nil leaves them as they are, so a caller unaware of
		// providers doesn't remove them; an empty list removes them all.
		if source.Providers != nil {
			if err := d.delete(ctx, tx, "sources_providers", "source_id", id); err != nil {
				return err
			}
		}
		for _, p := range source.Providers {
			bs, err := json.Marshal(p.Config)
			if err != nil {
				return fmt.Errorf("provider %s: %w", p.Name, err)
			}
			if err := d.upsertRel(ctx, tx, "sources_providers", []string{"source_id", "name", "type", "path", "config"},
				[]string{"source_id", "name"},
				id, p.Name, p.Type, p.Path, string(bs)); err != nil {
				return fmt.Errorf("upsert of provider %s: %w", p.Name, err)
			}
		}

		// Upsert files
		files, err := source.Files()
		if err != nil {
			return err
		}

		for path, data := range files {
			if err := d.upsertRel(ctx, tx, "sources_data", []string{"source_id", "path", "data"}, []string{"source_id", "path"}, id, path, []byte(data)); err != nil {
				return err
			}
		}

		// Upsert requirements
		var sources []int
		for _, r := range source.Requirements {
			if r.Source != nil {
				reqID, err := d.lookupRequiredID(ctx, tx, tenant, "sources", *r.Source)
				if err != nil {
					return fmt.Errorf("lookup id of requirement source %s: %w", *r.Source, err)
				}
				var opts sql.Null[string]
				var m map[string]any
				if r.AutoMount != nil {
					m = map[string]any{"automount": *r.AutoMount}
				}
				if len(m) > 0 {
					opts0, err := json.Marshal(m)
					if err != nil {
						return err
					}
					opts.V, opts.Valid = string(opts0), true
				}
				if err := d.upsertRel(ctx, tx, "sources_requirements", []string{"source_id", "requirement_id", "gitcommit", "path", "prefix", "options"},
					[]string{"source_id", "requirement_id"},
					id, reqID, r.Git.Commit, r.Path, r.Prefix, opts,
				); err != nil {
					return fmt.Errorf("upsert of requirement source link %s: %w", *r.Source, err)
				}
				sources = append(sources, reqID)
			}
		}

		if source.Requirements != nil {
			if err := d.deleteNotIn(ctx, tx, "sources_requirements", "source_id", id, "requirement_id", sources); err != nil {
				return err
			}
		}

		return nil
	})
}

func (d *Database) UpsertSecret(ctx context.Context, principal, tenant string, secret *config.Secret) error {
	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.prepareUpsert(ctx, tx, principal, tenant, "secrets", secret.Name, "secrets.create", "secrets.manage"); err != nil {
			return err
		}

		if len(secret.Value) > 0 {
			bs, err := json.Marshal(secret.Value)
			if err != nil {
				return err
			}

			_, err = d.upsert(ctx, tx, tenant, "secrets", []string{"name", "value"}, []string{"name"}, secret.Name, string(bs))
			return err
		}

		_, err := d.upsert(ctx, tx, tenant, "secrets", []string{"name", "value"}, []string{"name"}, secret.Name, nil)
		return err
	})
}

func (d *Database) UpsertStack(ctx context.Context, principal, tenant string, stack *config.Stack) error {
	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.prepareUpsert(ctx, tx, principal, tenant, "stacks", stack.Name, "stacks.create", "stacks.manage"); err != nil {
			return err
		}

		selector, err := json.Marshal(stack.Selector)
		if err != nil {
			return err
		}

		var exclude *[]byte
		if stack.ExcludeSelector != nil {
			bs, err := json.Marshal(stack.ExcludeSelector)
			if err != nil {
				return err
			}
			exclude = &bs
		}

		id, err := d.upsert(ctx, tx, tenant, "stacks", []string{"name", "selector", "exclude_selector"}, []string{"name"}, stack.Name, string(selector), exclude)
		if err != nil {
			return err
		}

		for _, r := range stack.Requirements {
			if r.Source != nil {
				sourceID, err := d.lookupRequiredID(ctx, tx, tenant, "sources", *r.Source)
				if err != nil {
					return fmt.Errorf("lookup source %s: %w", *r.Source, err)
				}
				var opts sql.Null[string]
				var m map[string]any
				if r.AutoMount != nil {
					m = map[string]any{"automount": *r.AutoMount}
				}
				if len(m) > 0 {
					opts0, err := json.Marshal(m)
					if err != nil {
						return err
					}
					opts.V, opts.Valid = string(opts0), true
				}
				if err := d.upsertRel(ctx, tx, "stacks_requirements", []string{"stack_id", "source_id", "gitcommit", "path", "prefix", "options"}, []string{"stack_id", "source_id"},
					id, sourceID, r.Git.Commit, r.Path, r.Prefix, opts); err != nil {
					return err
				}
			}
		}

		return nil
	})
}

func (d *Database) UpsertToken(ctx context.Context, principal, tenant string, token *config.Token) error {
	if len(token.Scopes) != 1 {
		return fmt.Errorf("exactly one scope must be provided for token %q", token.Name)
	}

	return tx1(ctx, d, func(tx *sql.Tx) error {
		if err := d.prepareUpsert(ctx, tx, principal, tenant, "tokens", token.Name, "tokens.create", "tokens.manage"); err != nil {
			return err
		}

		if err := d.upsertNoID(ctx, tx, "", "tokens", []string{"name", "api_key"}, []string{"name"}, token.Name, hashAPIKey(token.APIKey)); err != nil {
			return err
		}

		return d.UpsertPrincipalTx(ctx, tx, Principal{Id: token.Name, Role: token.Scopes[0].Role, Tenant: tenant})
	})
}

func (d *Database) prepareUpsert(ctx context.Context, tx *sql.Tx, principal, tenant, resource, name string, permCreate, permUpdate string) error {

	var ad ext_authz.AccessDescriptor

	if err := d.resourceExists(ctx, tx, tenant, resource, name); err == nil {
		ad = d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource(resource).WithPermission(permUpdate).WithName(name)
	} else if errors.Is(err, ErrNotFound) {
		ad = d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource(resource).WithPermission(permCreate)
		if err := d.upsertNoID(ctx, tx, tenant, "resource_permissions", []string{"name", "resource", "principal_id", "role"}, []string{"name", "resource"}, name, resource, principal, "owner"); err != nil {
			return err
		}
	} else {
		return err
	}

	if !d.authorizer.Check(ctx, tx, d.arg, ad) {
		return ErrNotAuthorized
	}

	return nil
}

func (d *Database) prepareDelete(ctx context.Context, tx *sql.Tx, principal, tenant, resource, name string, permUpdate string) error {

	ad := d.accessFactory().WithPrincipal(principal).WithTenant(tenant).WithResource(resource).WithPermission(permUpdate).WithName(name)
	if d.authorizer.Check(ctx, tx, d.arg, ad) {
		return d.resourceExists(ctx, tx, tenant, resource, name) // only inform about existence if authorized
	}

	return ErrNotAuthorized
}

func (d *Database) resourceExists(ctx context.Context, tx *sql.Tx, tenant, table, name string) error {
	var exists any
	var err error
	if table == "tokens" { // special case: tokens are not per tenant
		err = tx.QueryRowContext(ctx, fmt.Sprintf("SELECT 1 FROM %v as T WHERE T.name = %s", table, d.arg(0)), name).Scan(&exists)
	} else {
		err = tx.QueryRowContext(ctx, fmt.Sprintf("SELECT 1 FROM %v as T WHERE T.name = %s AND T.tenant_id = (SELECT id FROM tenants WHERE name = %s)", table, d.arg(0), d.arg(1)), name, tenant).Scan(&exists)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// NOTE(sr): We could avoid this and do it all in SQL. Future cleanup opportunity.
func (d *Database) lookupID(ctx context.Context, tx *sql.Tx, tenant, table, name string) (int, error) {
	var id int
	query := fmt.Sprintf("SELECT id FROM %s WHERE (name = %s AND tenant_id = (SELECT id FROM tenants WHERE name = %s))", table, d.arg(0), d.arg(1))
	return id, tx.QueryRowContext(ctx, query, name, tenant).Scan(&id)
}

// lookupRequiredID is like lookupID but reports a missing row as
// ErrInvalidReference rather than the raw sql.ErrNoRows. Use it when the
// caller's input must reference an existing row (e.g. a bundle requirement
// naming an existing source); a missing row is then equivalent to a
// foreign-key "no referenced row" violation.
func (d *Database) lookupRequiredID(ctx context.Context, tx *sql.Tx, tenant, table, name string) (int, error) {
	id, err := d.lookupID(ctx, tx, tenant, table, name)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w: %s %q does not exist", ErrInvalidReference, table, name)
	}
	return id, err
}

func (d *Database) upsert(ctx context.Context, tx *sql.Tx, tenant, table string, columns []string, primaryKey []string, values ...any) (int, error) {
	return d.upsertReturning(ctx, true, false, tx, tenant, table, columns, primaryKey, values...)
}

func (d *Database) upsertNoID(ctx context.Context, tx *sql.Tx, tenant, table string, columns []string, primaryKey []string, values ...any) error {
	_, err := d.upsertReturning(ctx, false, false, tx, tenant, table, columns, primaryKey, values...)
	return err
}

func (d *Database) upsertRel(ctx context.Context, tx *sql.Tx, table string, columns []string, primaryKey []string, values ...any) error {
	_, err := d.upsertReturning(ctx, false, false, tx, "", table, columns, primaryKey, values...)
	return err
}

func (d *Database) upsertReturning(ctx context.Context, returning, returningLastInsertID bool, tx *sql.Tx, tenant, table string, columns []string, primaryKey []string, values ...any) (int, error) {
	valueArgs := d.args(len(columns))
	if tenant != "" { // not a relation-only table
		// add tenant
		columns = append(columns, "tenant_id")
		primaryKey = append(primaryKey, "tenant_id")
		valueArgs = append(valueArgs, "(SELECT id FROM tenants WHERE tenants.name = "+d.arg(len(columns)-1)+")")
		values = append(values, tenant)
	}

	var query string
	switch d.kind {
	case sqlite, postgres, cockroach:
		set := make([]string, 0, len(columns))
		for i := range columns {
			if !slices.Contains(primaryKey, columns[i]) { // do not update primary key columns
				set = append(set, fmt.Sprintf("%s = EXCLUDED.%s", columns[i], columns[i]))
			}
		}

		if len(set) == 0 {
			query = fmt.Sprintf(`INSERT INTO %s (%s) SELECT %s ON CONFLICT (%s) DO NOTHING`, table, strings.Join(columns, ", "),
				strings.Join(valueArgs, ", "),
				strings.Join(primaryKey, ", "))
		} else {
			query = fmt.Sprintf(`INSERT INTO %s (%s) SELECT %s ON CONFLICT (%s) DO UPDATE SET %s`, table, strings.Join(columns, ", "),
				strings.Join(valueArgs, ", "),
				strings.Join(primaryKey, ", "),
				strings.Join(set, ", "))
		}

	case mysql:
		set := make([]string, 0, len(columns))

		if returning && returningLastInsertID {
			// Include id = LAST_INSERT_ID(id) so that LastInsertId() returns the
			// correct row ID even when the row already exists and is updated.
			set = append(set, "id = LAST_INSERT_ID(id)")
		}

		for i := range columns {
			set = append(set, fmt.Sprintf("%s = VALUES(%s)", columns[i], columns[i]))
		}

		query = fmt.Sprintf(`INSERT INTO %s (%s) VALUES (%s) ON DUPLICATE KEY UPDATE %s`, table, strings.Join(columns, ", "),
			strings.Join(valueArgs, ", "),
			strings.Join(set, ", "))
	}

	if returning {
		if d.kind == mysql { // MySQL has no "... RETURNING (cols)"
			result, err := tx.ExecContext(ctx, query, values...)
			if err != nil {
				return 0, translateStoreError(err)
			}

			if returningLastInsertID {
				// retrieve the inserted row's ID instead of performing a follow-up SELECT query.
				id, err := result.LastInsertId()
				if err != nil {
					return 0, err
				}
				return int(id), nil
			}

			// Filter on the tenant too: rows are only unique within one, so
			// without it a same-named row in another tenant matches just as
			// well, and the caller goes on to write that tenant's rows.
			var id int
			query = fmt.Sprintf("SELECT %[1]s.id FROM %[1]s JOIN tenants ON tenants.id = %[1]s.tenant_id WHERE %[1]s.%[2]s = %[3]s AND tenants.name = %[4]s",
				table, primaryKey[0], d.arg(0), d.arg(1))
			return id, tx.QueryRowContext(ctx, query, values[0], tenant).Scan(&id)
		}
		var id int
		query += " RETURNING id"
		if err := tx.QueryRowContext(ctx, query, values...).Scan(&id); err != nil {
			return 0, translateStoreError(err)
		}
		return id, nil
	} else {
		_, err := tx.ExecContext(ctx, query, values...)
		return 0, translateStoreError(err)
	}
}

func (d *Database) delete(ctx context.Context, tx *sql.Tx, table, keyColumn string, keyValue any) error {
	query := fmt.Sprintf("DELETE FROM %s WHERE %s = %s", table, keyColumn, d.arg(0))
	_, err := tx.ExecContext(ctx, query, keyValue)
	return translateStoreError(err)
}

func (d *Database) deleteNotIn(ctx context.Context, tx *sql.Tx, table, keyColumn string, keyValue any, column string, values []int) error {
	if len(values) == 0 {
		return d.delete(ctx, tx, table, keyColumn, keyValue)
	}

	placeholders := make([]string, len(values))
	for i := range values {
		placeholders[i] = d.arg(i + 1)
	}
	query := fmt.Sprintf("DELETE FROM %s WHERE %s = %s AND %s NOT IN (%s)", table, keyColumn, d.arg(0), column, strings.Join(placeholders, ", "))

	args := make([]any, 0, 1+len(values))
	args = append(args, keyValue)
	for _, v := range values {
		args = append(args, v)
	}
	_, err := tx.ExecContext(ctx, query, args...)
	return err
}

func (d *Database) arg(i int) string {
	switch d.kind {
	case postgres, cockroach:
		return "$" + strconv.Itoa(i+1)
	}
	return "?"
}

func (d *Database) args(n int) []string {
	args := make([]string, n)
	for i := range n {
		args[i] = d.arg(i)
	}

	return args
}

func executeTx(ctx context.Context, db *sql.DB, txOpts *sql.TxOptions, f func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() {
		_ = tx.Rollback()
	}()

	if err := f(tx); err != nil {
		return err
	}

	return tx.Commit()
}

func tx1(ctx context.Context, db *Database, f func(*sql.Tx) error) error {
	return db.executeTx(ctx, db.db, nil, func(tx *sql.Tx) error {
		if err := db.applySearchPath(ctx, tx); err != nil {
			return err
		}
		return f(tx)
	})
}

func tx3[T any, U bool | string](ctx context.Context, db *Database, f func(*sql.Tx) (T, U, error)) (T, U, error) {
	var (
		t   T
		u   U
		err error
	)
	err = db.executeTx(ctx, db.db, nil, func(tx *sql.Tx) error {
		if err := db.applySearchPath(ctx, tx); err != nil {
			return err
		}
		t, u, err = f(tx)
		return err
	})
	return t, u, err
}

// applySearchPath scopes tx to the configured schema so OCP's unqualified
// table names resolve there. SET LOCAL keeps it to this transaction, so it
// doesn't leak across a shared pool and stays compatible with a following
// SET TRANSACTION AS OF SYSTEM TIME.
func (d *Database) applySearchPath(ctx context.Context, tx *sql.Tx) error {
	stmt := d.searchPathStmt()
	if stmt == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, stmt)
	return err
}

func (d *Database) searchPathStmt() string {
	if d.schema == "" || (d.kind != cockroach && d.kind != postgres) {
		return ""
	}
	return "SET LOCAL search_path = " + d.schema
}

// applyFollowerRead switches tx to read a slightly stale (a few seconds old)
// snapshot via CockroachDB follower reads, so it reads a fixed point in the
// past that can't conflict with concurrent writes to the tables it scans.
// Must be called before any other statement runs on tx. No-op when stale
// reads aren't requested, or outside CockroachDB.
func (d *Database) applyFollowerRead(ctx context.Context, tx *sql.Tx, stale bool) error {
	if !stale || d.kind != cockroach {
		return nil
	}
	_, err := tx.ExecContext(ctx, "SET TRANSACTION AS OF SYSTEM TIME follower_read_timestamp()")
	return err
}

// withBusyTimeout makes every pooled SQLite connection wait for locks instead
// of failing immediately with SQLITE_BUSY.
func withBusyTimeout(dsn string) string {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "_pragma=busy_timeout(10000)"
}

// newRDSMySQLConfig builds the connection config for IAM-authenticated RDS MySQL. It starts from
// [mysqldriver.NewConfig] rather than a struct literal: the zero-value Config has a nil Loc, which
// makes the driver panic when binding any time.Time argument.
func newRDSMySQLConfig(user, addr, dbName, tlsConfigName string) *mysqldriver.Config {
	cfg := mysqldriver.NewConfig()
	cfg.User = user
	cfg.Net = "tcp"
	cfg.Addr = addr
	cfg.DBName = dbName
	cfg.AllowCleartextPasswords = true // IAM auth tokens are sent as cleartext over TLS
	cfg.AllowNativePasswords = true
	cfg.AllowOldPasswords = true
	cfg.TLSConfig = tlsConfigName
	cfg.MultiStatements = true // required for migrations
	cfg.ParseTime = true       // required for scanning time.Time columns
	return cfg
}
