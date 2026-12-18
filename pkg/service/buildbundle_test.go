package service_test

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa-control-plane/internal/config"
	"github.com/open-policy-agent/opa-control-plane/internal/logging"
	pkgdatabase "github.com/open-policy-agent/opa-control-plane/pkg/database"
	objectstore "github.com/open-policy-agent/opa-control-plane/pkg/objectstorage"
	"github.com/open-policy-agent/opa-control-plane/pkg/service"
)

// namesStorage records the name of every bundle uploaded to it.
type namesStorage struct {
	mu    sync.Mutex
	names []string
}

func (n *namesStorage) Upload(_ context.Context, _ io.ReadSeeker, opts objectstore.UploadOptions) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.names = append(n.names, opts.Name)
	return nil
}

func (*namesStorage) Download(context.Context) (io.Reader, error) { return nil, nil }

func newBuildBundleService(t *testing.T, cfg *config.Root, dir string, storage objectstore.ObjectStorage) *service.Service {
	t.Helper()

	svc := service.New().
		WithConfig(cfg).
		WithPersistenceDir(filepath.Join(dir, "data")).
		WithMigrateDB(true).
		WithStorage(storage).
		WithLogger(logging.NewLogger(logging.Config{Level: logging.LevelDebug}))

	// The in-memory database is shared by name; close it so it doesn't leak into other tests.
	t.Cleanup(svc.Database().CloseDB)

	return svc
}

func TestBuildBundle_Success(t *testing.T) {
	dir := t.TempDir()
	storage := &errStorage{}
	svc := newBuildBundleService(t, gitBundleConfig(t, dir), dir, storage)

	status, err := svc.BuildBundle(t.Context(), "default", "test_bundle")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != service.BuildStateSuccess {
		t.Fatalf("expected %v, got %v: %s", service.BuildStateSuccess, status.State, status.Message)
	}
	if got := storage.calls.Load(); got != 1 {
		t.Fatalf("expected one upload, got %d", got)
	}

	latest, err := svc.Database().GetLatestBundleStatus(t.Context(), "internal", "default", "test_bundle")
	if err != nil {
		t.Fatal(err)
	}
	if latest.Status != service.BuildStateSuccess.String() || latest.Phase != service.BuildPhasePush.String() {
		t.Fatalf("unexpected recorded status: %s in phase %s", latest.Status, latest.Phase)
	}

	// The service is reusable: another call builds again.
	if _, err := svc.BuildBundle(t.Context(), "default", "test_bundle"); err != nil {
		t.Fatal(err)
	}
	if got := storage.calls.Load(); got != 2 {
		t.Fatalf("expected two uploads, got %d", got)
	}
}

func TestBuildBundle_BuildsOnlyTheNamedBundle(t *testing.T) {
	dir := t.TempDir()

	h := writeGitRepo(t, filepath.Join(dir, "remotegit"), map[string]string{
		"foo.rego": "package foo\n\np := 7\n",
	}, nil)

	bs := render(t, `{
		bundles: {
			bundle_a: {requirements: [{source: test_src, git: {commit: "{{ .GitHash }}"}}]},
			bundle_b: {requirements: [{source: test_src, git: {commit: "{{ .GitHash }}"}}]},
		},
		sources: {
			test_src: {git: {repo: "{{ .Path }}/remotegit", reference: refs/heads/master}},
		},
	}`, struct {
		Path    string
		GitHash string
	}{Path: dir, GitHash: h.String()})

	cfg, err := config.Parse(bs)
	if err != nil {
		t.Fatal(err)
	}

	storage := &namesStorage{}
	svc := newBuildBundleService(t, cfg, dir, storage)

	status, err := svc.BuildBundle(t.Context(), "default", "bundle_b")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != service.BuildStateSuccess {
		t.Fatalf("expected %v, got %v: %s", service.BuildStateSuccess, status.State, status.Message)
	}

	if len(storage.names) != 1 || storage.names[0] != "bundle_b" {
		t.Fatalf("expected only bundle_b to be uploaded, got %v", storage.names)
	}
	if _, err := svc.Database().GetLatestBundleStatus(t.Context(), "internal", "default", "bundle_a"); err == nil {
		t.Fatal("bundle_a was not built, but has a status")
	}
}

func TestBuildBundle_UnknownBundle(t *testing.T) {
	dir := t.TempDir()
	svc := newBuildBundleService(t, gitBundleConfig(t, dir), dir, &errStorage{})

	_, err := svc.BuildBundle(t.Context(), "default", "no_such_bundle")
	if !errors.Is(err, pkgdatabase.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestBuildBundle_FailedUploadIsAStatus(t *testing.T) {
	dir := t.TempDir()
	svc := newBuildBundleService(t, gitBundleConfig(t, dir), dir, &errStorage{err: errors.New("storage is down")})

	status, err := svc.BuildBundle(t.Context(), "default", "test_bundle")
	if err != nil {
		t.Fatalf("a failed build is a status, not an error: %v", err)
	}
	if status.State != service.BuildStatePushFailed {
		t.Fatalf("expected %v, got %v", service.BuildStatePushFailed, status.State)
	}

	latest, err := svc.Database().GetLatestBundleStatus(t.Context(), "internal", "default", "test_bundle")
	if err != nil {
		t.Fatal(err)
	}
	if latest.Status != service.BuildStatePushFailed.String() {
		t.Fatalf("unexpected recorded status: %s", latest.Status)
	}
}

func TestBuildBundle_PendingUploadIsNotRecorded(t *testing.T) {
	dir := t.TempDir()
	svc := newBuildBundleService(t, gitBundleConfig(t, dir), dir, &errStorage{err: objectstore.ErrPending})

	status, err := svc.BuildBundle(t.Context(), "default", "test_bundle")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != service.BuildStatePending {
		t.Fatalf("expected %v, got %v: %s", service.BuildStatePending, status.State, status.Message)
	}

	if latest, err := svc.Database().GetLatestBundleStatus(t.Context(), "internal", "default", "test_bundle"); err == nil && latest != nil {
		t.Fatalf("expected no recorded status for a pending upload, got %s", latest.Status)
	}
}

func TestBuildBundle_ConfigErrorIsRecorded(t *testing.T) {
	dir := t.TempDir()

	h := writeGitRepo(t, filepath.Join(dir, "remotegit"), map[string]string{
		"foo.rego": "package foo\n\np := 7\n",
	}, nil)
	h2 := writeGitFiles(t, filepath.Join(dir, "remotegit"), map[string]string{
		"foo.rego": "package foo\n\np := 8\n",
	})

	bs := render(t, `{
		bundles: {
			test_bundle: {
				requirements: [
					{source: test_src, git: {commit: "{{ .GitHash }}"}},
					{source: other_src},
				],
			},
		},
		sources: {
			test_src: {git: {repo: "{{ .Path }}/remotegit", reference: refs/heads/master}},
			other_src: {requirements: [{source: test_src, git: {commit: "{{ .GitHash2 }}"}}]},
		},
	}`, struct {
		Path              string
		GitHash, GitHash2 string
	}{Path: dir, GitHash: h.String(), GitHash2: h2.String()})

	cfg, err := config.Parse(bs)
	if err != nil {
		t.Fatal(err)
	}

	storage := &errStorage{}
	svc := newBuildBundleService(t, cfg, dir, storage)

	status, err := svc.BuildBundle(t.Context(), "default", "test_bundle")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != service.BuildStateConfigError {
		t.Fatalf("expected %v, got %v", service.BuildStateConfigError, status.State)
	}
	if storage.calls.Load() != 0 {
		t.Fatal("a bundle with a configuration error must not be uploaded")
	}

	latest, err := svc.Database().GetLatestBundleStatus(t.Context(), "internal", "default", "test_bundle")
	if err != nil {
		t.Fatal(err)
	}
	if latest.Status != service.BuildStateConfigError.String() || latest.ErrorMessage == nil || *latest.ErrorMessage != status.Message {
		t.Fatalf("unexpected recorded status: %+v", latest)
	}
}

// buildWithRequiredSource builds test_bundle, whose only path to the source
// "needed" is described by cfg, and expects it to succeed. If the build did not
// load "needed", it would fail with a missing source.
func buildWithRequiredSource(t *testing.T, cfg string) {
	t.Helper()
	dir := t.TempDir()

	writeGitRepo(t, filepath.Join(dir, "remotegit"), map[string]string{
		"foo.rego": "package foo\n\np := 7\n",
	}, nil)

	parsed, err := config.Parse(render(t, cfg, struct{ Path string }{Path: dir}))
	if err != nil {
		t.Fatal(err)
	}

	svc := newBuildBundleService(t, parsed, dir, &errStorage{})

	status, err := svc.BuildBundle(t.Context(), "default", "test_bundle")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != service.BuildStateSuccess {
		t.Fatalf("expected %v, got %v: %s", service.BuildStateSuccess, status.State, status.Message)
	}
}

func TestBuildBundle_LoadsSourcesRequiredByStacks(t *testing.T) {
	buildWithRequiredSource(t, `{
		bundles: {
			test_bundle: {labels: {foo: bar}},
		},
		stacks: {
			test_stack: {selector: {foo: [bar]}, requirements: [{source: needed}]},
		},
		sources: {
			needed: {git: {repo: "{{ .Path }}/remotegit", reference: refs/heads/master}},
		},
	}`)
}

func TestBuildBundle_LoadsSourcesRequiredBySources(t *testing.T) {
	buildWithRequiredSource(t, `{
		bundles: {
			test_bundle: {requirements: [{source: outer}]},
		},
		sources: {
			outer: {requirements: [{source: needed}]},
			needed: {git: {repo: "{{ .Path }}/remotegit", reference: refs/heads/master}},
		},
	}`)
}
