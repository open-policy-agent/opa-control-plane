package builder_test

import (
	"strings"
	"testing"

	"github.com/open-policy-agent/opa-control-plane/internal/config"
	"github.com/open-policy-agent/opa-control-plane/pkg/builder"
)

func TestBuilderRegoVersion(t *testing.T) {
	v0Only := "package app.v0\np[x] { x := 1 }\n"
	v1Only := "package app.v1\nallow if input.x == 1\n"

	// src is a bundle requiring a single source of one directory.
	src := func(d contribDir, reqs ...config.Requirement) []contribSource {
		if len(reqs) == 0 {
			reqs = []config.Requirement{req("src")}
		}
		return []contribSource{
			{name: "bundle", requirements: reqs},
			{name: "src", dirs: []contribDir{d}},
		}
	}

	for _, tc := range []struct {
		name     string
		version  *int // passed to WithRegoVersion, if set
		srcs     []contribSource
		exp      int
		expRoots []string // checked if set
		expErr   string
	}{
		{
			name: "unset is v0",
			srcs: src(contribDir{files: map[string]string{"x.rego": v0Only}}),
			exp:  0,
		},
		{
			name:    "v0",
			version: new(0),
			srcs:    src(contribDir{files: map[string]string{"x.rego": v0Only}}),
			exp:     0,
		},
		{
			name:    "v1",
			version: new(1),
			srcs:    src(contribDir{files: map[string]string{"x.rego": v1Only}}),
			exp:     1,
		},
		{
			name:    "v1 rejects v0 syntax",
			version: new(1),
			srcs:    src(contribDir{files: map[string]string{"x.rego": v0Only}}),
			expErr:  "source src find roots:",
		},
		{
			name:     "v1 with mounts",
			version:  new(1),
			srcs:     src(contribDir{files: map[string]string{"x.rego": v1Only}}, mnt("src", "app", "mounted")),
			exp:      1,
			expRoots: []string{"mounted/v1"},
		},
		{
			// The rewritten module must be rendered as v1 to be parsed again.
			name:     "source manifest v1 with mounts",
			srcs:     src(contribDir{files: map[string]string{"x.rego": v1Only, ".manifest": `{"rego_version": 1}`}}, mnt("src", "app", "mounted")),
			exp:      1,
			expRoots: []string{"mounted/v1"},
		},
		{
			name:    "v1 for every source",
			version: new(1),
			srcs: []contribSource{
				{name: "bundle", requirements: []config.Requirement{req("a"), req("b")}},
				{name: "a", dirs: []contribDir{{files: map[string]string{"x.rego": v1Only}}}},
				{name: "b", dirs: []contribDir{{files: map[string]string{"y.rego": "package app.other\ndeny contains 1 if true\n"}}}},
			},
			exp: 1,
		},
		{
			name:    "source manifest v0 takes precedence",
			version: new(1),
			srcs:    src(contribDir{files: map[string]string{"x.rego": v0Only, ".manifest": `{"rego_version": 0}`}}),
			exp:     0,
		},
		{
			name:    "source manifest v1 takes precedence",
			version: new(0),
			srcs:    src(contribDir{files: map[string]string{"x.rego": v1Only, ".manifest": `{"rego_version": 1}`}}),
			exp:     1,
		},
		{
			name:    "source manifest without rego_version",
			version: new(1),
			srcs:    src(contribDir{files: map[string]string{"x.rego": v1Only, ".manifest": `{"revision": "r"}`}}),
			exp:     1,
		},
		{
			name:    "contribution takes precedence",
			version: new(1),
			srcs: src(contribDir{
				files:   map[string]string{"x.rego": v0Only},
				contrib: &builder.Contribution{RegoVersion: new(0)},
			}),
			exp: 0,
		},
		{
			name:    "bundle without directories",
			version: new(1),
			srcs:    []contribSource{{name: "bundle"}},
			exp:     1,
		},
		{
			name:    "unsupported",
			version: new(2),
			srcs:    src(contribDir{files: map[string]string{"x.rego": v0Only}}),
			expErr:  "unsupported rego version 2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := builder.New()
			if tc.version != nil {
				b = b.WithRegoVersion(*tc.version)
			}
			bndl, err := buildWith(t, b, tc.srcs)
			if tc.expErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.expErr) {
					t.Fatalf("expected error containing %q, got %v", tc.expErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := *bndl.Manifest.RegoVersion; got != tc.exp {
				t.Errorf("expected rego_version %d, got %d", tc.exp, got)
			}
			if tc.expRoots != nil {
				checkRoots(t, bndl, tc.expRoots...)
			}
		})
	}
}
