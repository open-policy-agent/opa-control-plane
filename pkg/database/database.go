// Package database provides a public API for OPA Control Plane database operations.
//
// This package wraps the internal database layer, exposing Bundle, Source,
// Source Data and Secret CRUD operations using typed config structs. External
// consumers work directly with config.Bundle and config.Source types, and see
// secrets by name, type and metadata, never by value.
//
// Example usage:
//
//	db := database.New()
//	db.WithAuthorizer(myAuthorizer)
//	if err := db.InitDBWithConfig(ctx, &config.DatabaseConfig{
//	    SQL: &config.SQLDatabaseConfig{Driver: "sqlite3", DSN: "file::memory:?cache=shared"},
//	}); err != nil {
//	    log.Fatal(err)
//	}
//	defer db.CloseDB()
//
//	// Upsert a bundle
//	bundle := &config.Bundle{Name: "my-bundle", Requirements: config.Requirements{{Source: ptr("my-source")}}}
//	if err := db.UpsertBundle(ctx, "admin", "default", bundle); err != nil {
//	    log.Fatal(err)
//	}
//
//	// Get a bundle
//	b, err := db.GetBundle(ctx, "admin", "default", "my-bundle")
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"iter"

	jp "github.com/evanphx/json-patch/v5"

	internalconfig "github.com/open-policy-agent/opa-control-plane/internal/config"
	internaldatabase "github.com/open-policy-agent/opa-control-plane/internal/database"
	ext_authz "github.com/open-policy-agent/opa-control-plane/pkg/authz"
	"github.com/open-policy-agent/opa-control-plane/pkg/config"
)

// Re-export sentinel errors.
var (
	ErrNotFound         = internaldatabase.ErrNotFound
	ErrNotAuthorized    = internaldatabase.ErrNotAuthorized
	ErrAlreadyExists    = internaldatabase.ErrAlreadyExists
	ErrConflict         = internaldatabase.ErrConflict
	ErrInvalidReference = internaldatabase.ErrInvalidReference
)

// ErrInvalidJSON indicates the provided JSON could not be deserialized into the expected type.
var ErrInvalidJSON = errors.New("invalid JSON")

// invalidJSON wraps an unmarshalling error with ErrInvalidJSON so callers can
// use errors.Is(err, ErrInvalidJSON) to detect malformed input.
func invalidJSON(typeName string, err error) error {
	return fmt.Errorf("%w: failed to decode %s: %v", ErrInvalidJSON, typeName, err)
}

// Database wraps the internal database layer, providing a typed API
// for external consumers.
type Database struct {
	db *internaldatabase.Database
}

// New creates a new Database instance with default configuration.
func New() *Database {
	return &Database{db: internaldatabase.New()}
}

// NewFromDB creates a Database that shares the given *sql.DB connection pool.
// The driver parameter must match the underlying driver: "sqlite3", "sqlite",
// "postgres", "pgx", "cockroachdb", or "mysql".
// Use this to share a connection (and transactions) with an external caller.
func NewFromDB(db *sql.DB, driver string) (*Database, error) {
	idb, err := internaldatabase.NewFromDB(db, driver)
	if err != nil {
		return nil, err
	}
	return &Database{db: idb}, nil
}

// WithAuthorizer sets the authorizer for permission checks.
func (d *Database) WithAuthorizer(a ext_authz.Authorizer) *Database {
	d.db = d.db.WithAuthorizer(a)
	return d
}

// WithAccessFactory sets the factory for creating access descriptors.
func (d *Database) WithAccessFactory(af ext_authz.AccessFactory) *Database {
	d.db = d.db.WithAccessFactory(af)
	return d
}

// WithSchema makes OCP's unqualified table names resolve in the named schema
// via search_path, applied per transaction. Empty (the default) leaves
// search_path untouched. No-op outside PostgreSQL and CockroachDB. Errors if
// schema isn't a plain SQL identifier.
func (d *Database) WithSchema(schema string) (*Database, error) {
	idb, err := d.db.WithSchema(schema)
	if err != nil {
		return nil, err
	}
	d.db = idb
	return d, nil
}

// InitDB initializes the database connection from a raw root configuration.
//
// Deprecated: prefer InitDBWithConfig for type-safe configuration.
func (d *Database) InitDB(ctx context.Context, rawConfig []byte) error {
	d.db = d.db.WithRawRootConfig(rawConfig)
	return d.db.InitDB(ctx)
}

// InitDBWithConfig initializes the database connection from a typed DatabaseConfig.
func (d *Database) InitDBWithConfig(ctx context.Context, cfg *config.DatabaseConfig) error {
	d.db = d.db.WithConfig(internalconfig.DatabaseFromPublic(cfg))
	return d.db.InitDB(ctx)
}

// CloseDB closes the underlying database connection.
func (d *Database) CloseDB() {
	d.db.CloseDB()
}

// DB returns the underlying *sql.DB for use with migration tooling.
func (d *Database) DB() *sql.DB {
	return d.db.DB()
}

// Dialect returns the SQL dialect name ("sqlite", "postgresql", "mysql", "cockroachdb").
func (d *Database) Dialect() (string, error) {
	return d.db.Dialect()
}

// Bundle CRUD

// GetBundle retrieves a bundle by name.
func (d *Database) GetBundle(ctx context.Context, principal, tenant, name string) (*config.Bundle, error) {
	return d.db.GetBundle(ctx, principal, tenant, name)
}

// ListBundles lists bundles for a tenant, returning the bundles and the next cursor.
func (d *Database) ListBundles(ctx context.Context, principal, tenant string, limit int, cursor string) ([]*config.Bundle, string, error) {
	return d.db.ListBundles(ctx, principal, tenant, internaldatabase.ListOptions{
		Limit:  limit,
		Cursor: cursor,
	})
}

// UpsertBundle creates or updates a bundle.
func (d *Database) UpsertBundle(ctx context.Context, principal, tenant string, bundle *config.Bundle) error {
	if bundle.Name == "" {
		return errors.New("bundle name is required")
	}
	return d.db.UpsertBundle(ctx, principal, tenant, bundle)
}

// DeleteBundle deletes a bundle by name.
func (d *Database) DeleteBundle(ctx context.Context, principal, tenant, name string) error {
	return d.db.DeleteBundle(ctx, principal, tenant, name)
}

// GetLatestBundleStatus returns the most recent status record for the given tenant and bundle
// across all revisions.
func (d *Database) GetLatestBundleStatus(ctx context.Context, principal, tenant, name string) (*config.BundleStatus, error) {
	return d.db.GetLatestBundleStatus(ctx, principal, tenant, name)
}

// ListBundleStatuses returns bundle status records for the given tenant and bundle,
// ordered by bundle status id DESC.
func (d *Database) ListBundleStatuses(ctx context.Context, principal, tenant, name, revision string, limit int) ([]*config.BundleStatus, error) {
	return d.db.ListBundleStatuses(ctx, principal, tenant, name, revision, limit)
}

// Source CRUD

// GetSource retrieves a source by name.
func (d *Database) GetSource(ctx context.Context, principal, tenant, name string) (*config.Source, error) {
	return d.db.GetSource(ctx, principal, tenant, name)
}

// ListSources lists sources for a tenant, returning the sources and the next cursor.
func (d *Database) ListSources(ctx context.Context, principal, tenant string, limit int, cursor string) ([]*config.Source, string, error) {
	return d.db.ListSources(ctx, principal, tenant, internaldatabase.ListOptions{
		Limit:  limit,
		Cursor: cursor,
	})
}

// UpsertSource creates or updates a source.
func (d *Database) UpsertSource(ctx context.Context, principal, tenant string, source *config.Source) error {
	if source.Name == "" {
		return errors.New("source name is required")
	}
	return d.db.UpsertSource(ctx, principal, tenant, source)
}

// DeleteSource deletes a source by name.
func (d *Database) DeleteSource(ctx context.Context, principal, tenant, name string) error {
	return d.db.DeleteSource(ctx, principal, tenant, name)
}

// Secret CRUD

// GetSecret retrieves a secret by name. Only the name is returned, never the value.
func (d *Database) GetSecret(ctx context.Context, principal, tenant, name string) (*config.SecretRef, error) {
	return d.db.GetSecret(ctx, principal, tenant, name)
}

// ListSecrets lists the secrets of a tenant by name, returning them and the next cursor.
func (d *Database) ListSecrets(ctx context.Context, principal, tenant string, limit int, cursor string) ([]*config.SecretRef, string, error) {
	return d.db.ListSecrets(ctx, principal, tenant, internaldatabase.ListOptions{
		Limit:  limit,
		Cursor: cursor,
	})
}

// UpsertSecret records a secret by name, without a value. Use it for secrets
// whose value is held elsewhere and resolved by a SecretProvider, so that they
// can be listed and referenced by sources and bundles.
func (d *Database) UpsertSecret(ctx context.Context, principal, tenant, name string) error {
	if name == "" {
		return errors.New("secret name is required")
	}
	return d.db.UpsertSecret(ctx, principal, tenant, &internalconfig.Secret{Name: name})
}

// GetSecretInfo retrieves a secret by name with its type and metadata, never its value.
func (d *Database) GetSecretInfo(ctx context.Context, principal, tenant, name string) (*config.SecretInfo, error) {
	return d.db.GetSecretInfo(ctx, principal, tenant, name)
}

// ListSecretInfos lists the secrets of a tenant with their type and metadata, returning them
// and the next cursor.
func (d *Database) ListSecretInfos(ctx context.Context, principal, tenant string, limit int, cursor string) ([]*config.SecretInfo, string, error) {
	return d.db.ListSecretInfos(ctx, principal, tenant, internaldatabase.ListOptions{
		Limit:  limit,
		Cursor: cursor,
	})
}

// UpsertSecretInfo records a secret's name, type and metadata, leaving any stored value alone.
func (d *Database) UpsertSecretInfo(ctx context.Context, principal, tenant string, info *config.SecretInfo) error {
	if info.Name == "" {
		return errors.New("secret name is required")
	}
	return d.db.UpsertSecretInfo(ctx, principal, tenant, info)
}

// DeleteSecret deletes a secret by name.
func (d *Database) DeleteSecret(ctx context.Context, principal, tenant, name string) error {
	return d.db.DeleteSecret(ctx, principal, tenant, name)
}

// SecretInUse reports whether any source or bundle references the secret, so that callers
// holding the value elsewhere can refuse to destroy it before deleting the secret.
func (d *Database) SecretInUse(ctx context.Context, principal, tenant, name string) (bool, error) {
	return d.db.SecretInUse(ctx, principal, tenant, name)
}

// Source Data CRUD

// SourcesDataGet retrieves source data at the given path.
// Returns the data, whether it was found, and any error.
func (d *Database) SourcesDataGet(ctx context.Context, sourceName, path, principal, tenant string) (any, bool, error) {
	return d.db.SourcesDataGet(ctx, sourceName, path, principal, tenant)
}

// SourcesDataPut stores source data at the given path.
func (d *Database) SourcesDataPut(ctx context.Context, sourceName, path string, data any, principal, tenant string) error {
	return d.db.SourcesDataPut(ctx, sourceName, path, data, principal, tenant)
}

// SourcesDataPatch applies a JSON Patch (RFC 6902) to source data at the given path.
// The patchJSON must be a valid JSON Patch array.
func (d *Database) SourcesDataPatch(ctx context.Context, sourceName, path, principal, tenant string, patchJSON []byte) error {
	patch, err := jp.DecodePatch(patchJSON)
	if err != nil {
		return invalidJSON("json patch", err)
	}
	return d.db.SourcesDataPatch(ctx, sourceName, path, principal, tenant, patch)
}

// SourcesDataDelete deletes source data at the given path.
func (d *Database) SourcesDataDelete(ctx context.Context, sourceName, path, principal, tenant string) error {
	return d.db.SourcesDataDelete(ctx, sourceName, path, principal, tenant)
}

// Utility

// Tenants iterates over all tenant names in the database.
func (d *Database) Tenants(ctx context.Context) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		for tenant, err := range d.db.Tenants(ctx) {
			if !yield(tenant.Name, err) {
				return
			}
		}
	}
}

// UpsertPrincipal creates or updates a principal (user/service account).
func (d *Database) UpsertPrincipal(ctx context.Context, id, role, tenant string) error {
	return d.db.UpsertPrincipal(ctx, internaldatabase.Principal{
		Id:     id,
		Role:   role,
		Tenant: tenant,
	})
}

// UpsertTenantWithPrincipal creates a tenant and its associated principal in a
// single transaction. Both inserts are idempotent.
func (d *Database) UpsertTenantWithPrincipal(ctx context.Context, tenantName, principalID, role string) error {
	return d.db.UpsertTenantWithPrincipal(ctx, tenantName, principalID, role)
}

// UpsertTenantWithPrincipalTx performs the tenant+principal upsert within an existing *sql.Tx.
// Use this when you need the operation to participate in a transaction managed by the caller.
// It applies this Database's configured schema (see WithSchema) to tx itself, so it works
// whether or not the caller's tx has already been scoped.
func (d *Database) UpsertTenantWithPrincipalTx(ctx context.Context, tx *sql.Tx, tenantName, principalID, role string) error {
	return d.db.UpsertTenantAndPrincipalTx(ctx, tx, tenantName, principalID, role)
}

// DeleteTenantTx deletes a tenant with its principals, tokens and permissions
// within tx. It returns ErrConflict if the tenant still owns bundles, sources,
// stacks or secrets, and does nothing if the tenant does not exist.
func (d *Database) DeleteTenantTx(ctx context.Context, tx *sql.Tx, tenantName string) error {
	return d.db.DeleteTenantTx(ctx, tx, tenantName)
}
