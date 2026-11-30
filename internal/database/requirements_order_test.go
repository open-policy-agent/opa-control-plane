package database_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"

	"github.com/open-policy-agent/opa-control-plane/internal/config"
	"github.com/open-policy-agent/opa-control-plane/internal/database"
	"github.com/open-policy-agent/opa-control-plane/internal/logging"
	"github.com/open-policy-agent/opa-control-plane/internal/migrations"
	"github.com/open-policy-agent/opa-control-plane/internal/test/dbs"
)

// TestRequirementsOrder checks that requirements come back sorted by source name,
// whatever order they were listed in. The order decides the order of the bundle
// roots, so it must not depend on how the database joins the rows.
func TestRequirementsOrder(t *testing.T) {
	ctx := context.Background()

	for databaseType, databaseConfig := range dbs.Configs(t) {
		t.Run(databaseType, func(t *testing.T) {
			t.Parallel()
			var ctr testcontainers.Container
			if databaseConfig.Setup != nil {
				ctr = databaseConfig.Setup(t)
				if databaseConfig.Cleanup != nil {
					t.Cleanup(databaseConfig.Cleanup(t, ctr))
				}
			}

			db, err := migrations.New().
				WithConfig(databaseConfig.Database(t, ctr).Database).
				WithLogger(logging.NewLogger(logging.Config{Level: logging.LevelDebug})).
				WithMigrate(true).Run(ctx)
			require.NoError(t, err)
			defer db.CloseDB()
			require.NoError(t, db.UpsertPrincipal(ctx, principal))

			names := []string{"zeta", "mid", "alpha"} // listed in this order
			sources := map[string]*config.Source{}
			reqs := make(config.Requirements, 0, len(names))
			for _, n := range names {
				sources[n] = &config.Source{Name: n}
				reqs = append(reqs, config.Requirement{Source: newString(n)})
			}
			sources["top"] = &config.Source{Name: "top", Requirements: reqs}
			root := config.Root{
				Bundles: map[string]*config.Bundle{"b": {Name: "b", Requirements: reqs}},
				Sources: sources,
				Stacks: map[string]*config.Stack{"s": {
					Name:         "s",
					Selector:     config.MustNewSelector(map[string]config.StringSet{"x": {"y"}}),
					Requirements: reqs,
				}},
				Database: &config.Database{SQL: &config.SQLDatabase{Driver: "sqlite3", DSN: database.SQLiteMemoryOnlyDSN}},
			}
			require.NoError(t, root.Unmarshal())
			require.NoError(t, db.LoadConfig(ctx, nil, "admin", tenant, &root))

			want := []string{"alpha", "mid", "zeta"}
			sourceNames := func(rs config.Requirements) []string {
				out := make([]string, 0, len(rs))
				for _, r := range rs {
					out = append(out, *r.Source)
				}
				return out
			}

			bundles, _, err := db.ListBundles(ctx, "admin", tenant, database.ListOptions{})
			require.NoError(t, err)
			require.Len(t, bundles, 1)
			require.Equal(t, want, sourceNames(bundles[0].Requirements), "bundle requirements")

			srcs, _, err := db.ListSources(ctx, "admin", tenant, database.ListOptions{})
			require.NoError(t, err)
			for _, s := range srcs {
				if s.Name == "top" {
					require.Equal(t, want, sourceNames(s.Requirements), "source requirements")
				}
			}

			stacks, _, err := db.ListStacks(ctx, "admin", tenant, database.ListOptions{})
			require.NoError(t, err)
			require.Len(t, stacks, 1)
			require.Equal(t, want, sourceNames(stacks[0].Requirements), "stack requirements")
		})
	}
}
