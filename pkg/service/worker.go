package service

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"time"

	"github.com/open-policy-agent/opa-control-plane/internal/config"
	"github.com/open-policy-agent/opa-control-plane/internal/database"
	ocp_fs "github.com/open-policy-agent/opa-control-plane/internal/fs"
	"github.com/open-policy-agent/opa-control-plane/internal/logging"
	"github.com/open-policy-agent/opa-control-plane/internal/progress"
	"github.com/open-policy-agent/opa-control-plane/internal/syncerr"
	"github.com/open-policy-agent/opa-control-plane/pkg/builder"
	"github.com/open-policy-agent/opa-control-plane/pkg/metrics"
	ext_os "github.com/open-policy-agent/opa-control-plane/pkg/objectstorage"
	pkgsync "github.com/open-policy-agent/opa-control-plane/pkg/sync"
)

var (
	defaultInterval = 30 * time.Second
	errorInterval   = 30 * time.Second
)

// BundleWorker is responsible for constructing a bundle from the source
// dependencies and uploading it to an object storage service. It uses a git
// synchronizer to pull the latest changes from the source repositories,
// constructs a bundle using the builder package, and uploads the resulting
// bundle to an S3-compatible object storage service.
type BundleWorker struct {
	bundleDir     string
	bundleConfig  *config.Bundle
	sourceConfigs config.Sources
	stackConfigs  config.Stacks
	synchronizers []sourceSynchronizer
	sources       []*builder.Source
	storage       ext_os.ObjectStorage
	changed       chan struct{}
	done          chan struct{}
	singleShot    bool
	log           *logging.Logger
	bar           *progress.Bar
	status        Status
	reported      bool
	interval      time.Duration
	database      *database.Database
	tenant        string
	metrics       *metrics.Metrics
}

// Synchronizer is an alias for pkgsync.Synchronizer, kept for compatibility.
//
// Deprecated: use pkgsync.Synchronizer.
type Synchronizer = pkgsync.Synchronizer

type sourceSynchronizer struct {
	sync       pkgsync.Synchronizer
	sourceName string
	sourceType string      // "git", "sql", "http", "s3", "providers"
	git        *config.Git // set for git sources
	entryName  string      // For datasources and provider entries: the name used as key in metadata

	// For provider entries: the directory to create before Execute (it is
	// emptied before each sync), and where to keep the entry's contribution.
	dir     string
	contrib *contribution
}

// contribution holds what a provider entry's Synchronizer contributed after
// its last Execute. The builder reads it through the entry directory's
// Dir.Contribution.
type contribution struct {
	c *builder.Contribution
}

func (c *contribution) get() *builder.Contribution {
	return c.c
}

func NewBundleWorker(bundleDir string, b *config.Bundle, sources []*config.Source, stacks []*config.Stack, logger *logging.Logger, bar *progress.Bar) *BundleWorker {
	return &BundleWorker{
		bundleDir:     bundleDir,
		bundleConfig:  b,
		sourceConfigs: sources,
		stackConfigs:  stacks,
		log:           logger,
		bar:           bar,
		changed:       make(chan struct{}), done: make(chan struct{}),
		interval: defaultInterval,
	}
}

func (worker *BundleWorker) WithSynchronizers(synchronizers []sourceSynchronizer) *BundleWorker {
	worker.synchronizers = synchronizers
	return worker
}

func (worker *BundleWorker) WithSources(sources []*builder.Source) *BundleWorker {
	worker.sources = sources
	return worker
}

func (worker *BundleWorker) WithStorage(storage ext_os.ObjectStorage) *BundleWorker {
	worker.storage = storage
	return worker
}

func (worker *BundleWorker) WithSingleShot(singleShot bool) *BundleWorker {
	worker.singleShot = singleShot
	return worker
}

func (worker *BundleWorker) WithInterval(d config.Duration) *BundleWorker {
	worker.interval = cmp.Or(time.Duration(d), defaultInterval)
	return worker
}

func (worker *BundleWorker) WithDatabase(database *database.Database) *BundleWorker {
	worker.database = database
	return worker
}

func (worker *BundleWorker) WithTenant(tenant string) *BundleWorker {
	worker.tenant = tenant
	return worker
}

func (worker *BundleWorker) WithMetrics(m *metrics.Metrics) *BundleWorker {
	worker.metrics = m
	return worker
}

func (worker *BundleWorker) Done() bool {
	select {
	case <-worker.done:
		return true
	default:
		return false
	}
}

func (worker *BundleWorker) UpdateConfig(b *config.Bundle, sources []*config.Source, stacks []*config.Stack) {
	if b == nil || !worker.bundleConfig.Equal(b) || !worker.sourceConfigs.Equal(sources) || !worker.stackConfigs.Equal(stacks) {
		worker.changeConfiguration()
	}
}

// Execute runs a bundle synchronization iteration: git sync, bundle construct
// and then push bundles to object storage.
func (w *BundleWorker) Execute(ctx context.Context) time.Time {
	startTime := time.Now() // Used for timing metric

	defer w.bar.Add(1)

	// If a configuration change was requested, request the worker to be removed from the pool and signal this worker being done.

	if w.configurationChanged() {
		return w.die(ctx)
	}

	// Wipe any old files synchronized during the previous run to avoid deleted files in database/http from reappearing to bundle bundles.
	for _, src := range w.sources {
		if err := src.Wipe(); err != nil {
			w.log.Warnf("failed to remove a directory for bundle %q: %v", w.bundleConfig.Name, err)
			return w.report(ctx, BuildStateInternalError, BuildPhaseSync, database.SentinelRevision, startTime, err)
		}
	}

	// Collect source metadata from synchronizers and structure by source type
	// Note: Metadata fields to compute are configured at synchronizer construction time
	sourceMetadata := make(map[string]map[string]any)
	syncFailed := func(err error) time.Time {
		w.log.Warnf("failed to synchronize bundle %q: %v", w.bundleConfig.Name, err)
		state := BuildStateSyncFailed
		if syncerr.IsUserError(err) {
			state = BuildStateUserError
		}
		return w.report(ctx, state, BuildPhaseSync, database.SentinelRevision, startTime, err)
	}
	for _, ss := range w.synchronizers {
		if ss.dir != "" {
			if err := os.MkdirAll(ss.dir, 0o755); err != nil {
				return w.report(ctx, BuildStateInternalError, BuildPhaseSync, database.SentinelRevision, startTime, err)
			}
		}
		metadata, err := ss.sync.Execute(ctx)
		if err != nil {
			return syncFailed(err)
		}
		if ss.contrib != nil {
			ss.contrib.c = nil
			if bc, ok := ss.sync.(pkgsync.BundleContributor); ok {
				c, err := bc.Contribution(ctx)
				if err != nil {
					return syncFailed(fmt.Errorf("source %q: provider %q: contribution: %w", ss.sourceName, ss.entryName, err))
				}
				ss.contrib.c = &builder.Contribution{Metadata: c.Metadata, Roots: c.Roots, RegoVersion: c.RegoVersion}
			}
		}
		if metadata != nil {
			if sourceMetadata[ss.sourceName] == nil {
				sourceMetadata[ss.sourceName] = make(map[string]any)
			}
			// For datasources (http, s3) and provider entries, nest metadata
			// under the entry name to support several per source:
			//   input.sources["src"].http["ds-name"].hash
			//   input.sources["src"].providers["entry-name"].field
			if ss.entryName != "" {
				typeMap, ok := sourceMetadata[ss.sourceName][ss.sourceType].(map[string]any)
				if !ok {
					typeMap = make(map[string]any)
					sourceMetadata[ss.sourceName][ss.sourceType] = typeMap
				}
				typeMap[ss.entryName] = metadata
			} else {
				sourceMetadata[ss.sourceName][ss.sourceType] = metadata
			}
		}
	}

	for _, src := range w.sources {
		buf, err := src.Transform(ctx)
		if buf != nil && buf.Len() > 0 {
			w.log.Debugf("transform %q: %s", src.Name, buf.String())
		}
		if err != nil {
			w.log.Warnf("failed to evaluate source %q for bundle %q: %v", src.Name, w.bundleConfig.Name, err)
			return w.report(ctx, BuildStateTransformFailed, BuildPhaseTransform, database.SentinelRevision, startTime, err)
		}
	}

	// A source's files are re-read from the database on every run, and a deleted
	// source reads as empty rather than as an error. Without this check a bundle
	// deleted mid-run would build empty and fail to push.
	if w.bundleDeleted(ctx) {
		w.log.Debugf("bundle %q was deleted during the run, skipping the build", w.bundleConfig.Name)
		w.reported = true // the status row is gone with the bundle
		return w.die(ctx)
	}

	buffer := bytes.NewBuffer(nil)

	_, needsBundleHash, _ := extractRevisionRefs(w.bundleConfig.Revision)

	gitMetadata := gitManifestMetadata(w.synchronizers, sourceMetadata)

	var resolvedRevision string
	b := builder.New().
		WithSources(w.sources).
		WithExcluded(w.bundleConfig.ExcludedFiles).
		WithTarget(w.bundleConfig.Options.Target).
		WithGenerated(w.bundleConfig.Options.Generated).
		WithCompiled(w.bundleConfig.Options.Compiled).
		WithManifestMetadata(gitMetadata).
		WithOutput(buffer).
		WithRevisionFunc(func(fsys fs.FS) (string, error) {
			var bundleHash string
			if needsBundleHash {
				var err error
				bundleHash, err = ocp_fs.HashFS(fsys)
				if err != nil {
					return "", err
				}
				// The metadata is in the archive, so it has to be in the revision too:
				// the same files at another commit must not reuse a revision.
				bundleHash, err = hashWithMetadata(bundleHash, gitMetadata)
				if err != nil {
					return "", err
				}
			}
			rev, err := resolveRevision(ctx, w.bundleConfig.Revision, sourceMetadata, bundleHash)
			if err != nil {
				return "", err
			}
			resolvedRevision = rev
			return rev, nil
		})

	if w.bundleConfig.Options.Optimization != nil {
		b = b.WithOptimizationLevel(w.bundleConfig.Options.Optimization.Level)
	}

	if err := b.Build(ctx); err != nil {
		w.log.Warnf("failed to build a bundle %q: %v", w.bundleConfig.Name, err)
		return w.report(ctx, BuildStateBuildFailed, BuildPhaseBuild, resolvedRevision, startTime, err)
	}

	if w.storage != nil {
		reader := bytes.NewReader(buffer.Bytes())
		if err := w.storage.Upload(ctx, reader, ext_os.UploadOptions{
			Tenant:    w.tenant,
			Name:      w.bundleConfig.Name,
			Revision:  resolvedRevision,
			TotalSize: reader.Size(),
		}); err != nil {
			if errors.Is(err, ext_os.ErrNotModified) {
				w.log.Debugf("Bundle %q built, not modified.", w.bundleConfig.Name)
				return w.report(ctx, BuildStateSuccess, BuildPhasePush, resolvedRevision, startTime, nil)
			}
			if errors.Is(err, ext_os.ErrPending) {
				// Record nothing: the push may still land, and the next cycle
				// reports the outcome.
				w.log.Infof("Bundle %q upload still pending.", w.bundleConfig.Name)
				if w.singleShot {
					// Keep die() from recording a cancellation.
					w.status = Status{State: BuildStatePending, Message: "upload still pending"}
					w.reported = true
					return w.die(ctx)
				}
				return time.Now().Add(errorInterval)
			}
			if errors.Is(err, ext_os.ErrUserError) {
				w.log.Infof("failed to upload bundle %q: %v", w.bundleConfig.Name, err)
				return w.report(ctx, BuildStateUserError, BuildPhasePush, resolvedRevision, startTime, err)
			}
			w.log.Warnf("failed to upload bundle %q: %v", w.bundleConfig.Name, err)
			return w.report(ctx, BuildStatePushFailed, BuildPhasePush, resolvedRevision, startTime, err)
		}

		w.log.Debugf("Bundle %q built and uploaded.", w.bundleConfig.Name)
		return w.report(ctx, BuildStateSuccess, BuildPhasePush, resolvedRevision, startTime, nil)
	}

	w.log.Debugf("Bundle %q built.", w.bundleConfig.Name)
	return w.report(ctx, BuildStateSuccess, BuildPhaseBuild, resolvedRevision, startTime, nil)
}

func (w *BundleWorker) report(ctx context.Context, state BuildState, phase BuildPhase, revision string, startTime time.Time, err error) time.Time {
	interval := w.interval
	msg := ""
	if err != nil {
		interval = errorInterval // faster retry on error
		msg = err.Error()
	}

	w.writeStatus(ctx, state, phase, revision, msg)

	if state == BuildStateSuccess {
		w.metrics.BundleBuildSucceeded(w.bundleConfig.Name, state.String(), startTime)
	} else {
		w.metrics.BundleBuildFailed(w.bundleConfig.Name, state.String())
	}

	if w.singleShot {
		return w.die(ctx)
	}

	return time.Now().Add(interval)
}

// writeStatus records the worker's current state in memory and, if a database
// is configured, persists it as a bundle status row.
//
// It deliberately skips metrics and the retry interval, which report() drives
// on top of this. That keeps it safe to call from die() too: a cancelled
// worker is neither a failed nor a successful build, so it shouldn't affect
// either.
func (w *BundleWorker) writeStatus(ctx context.Context, state BuildState, phase BuildPhase, revision string, msg string) {
	w.status = Status{State: state, Message: msg}
	w.reported = true

	if w.database != nil {
		if _, uerr := w.database.UpsertBundleStatus(ctx, w.tenant, w.bundleConfig.Name,
			revision, phase.String(), state.String(), msg); uerr != nil {
			w.log.Warnf("failed to track bundle status %q: %v", w.bundleConfig.Name, uerr)
		}
	}
}

// bundleDeleted reports whether the bundle no longer exists in the database.
func (w *BundleWorker) bundleDeleted(ctx context.Context) bool {
	if w.database == nil {
		return false
	}
	_, err := w.database.GetBundle(ctx, internalPrincipal, w.tenant, w.bundleConfig.Name)
	return errors.Is(err, database.ErrNotFound)
}

func (w *BundleWorker) changeConfiguration() {
	select {
	case <-w.changed:
	default:
		close(w.changed)
	}
}

func (w *BundleWorker) configurationChanged() bool {
	select {
	case <-w.changed:
		return true
	default:
		return false
	}
}

func (w *BundleWorker) die(ctx context.Context) time.Time {
	if !w.reported {
		w.writeStatus(ctx, BuildStateCancelled, BuildPhaseSync, database.SentinelRevision,
			"worker stopped due to a configuration change or shutdown before completing a build iteration")
	}

	for _, ss := range w.synchronizers {
		ss.sync.Close(ctx)
	}

	close(w.done)

	var zero time.Time
	return zero
}

// gitManifestMetadata describes the Git sources of a build under the reserved
// "ocp" manifest metadata key, or returns nil if there are none.
func gitManifestMetadata(syncs []sourceSynchronizer, sourceMetadata map[string]map[string]any) map[string]any {
	sources := map[string]any{}
	for _, ss := range syncs {
		if ss.git == nil {
			continue
		}
		info := map[string]any{"repo": redactedRepoURL(ss.git.Repo)}
		if ss.git.Reference != nil {
			info["reference"] = *ss.git.Reference
		}
		if m, ok := sourceMetadata[ss.sourceName][ss.sourceType].(map[string]any); ok {
			if commit, ok := m["commit"].(string); ok && commit != "" {
				info["commit"] = commit
			}
		}
		if ss.git.Path != nil {
			info["path"] = *ss.git.Path
		}
		sources[ss.sourceName] = info
	}
	if len(sources) == 0 {
		return nil
	}
	return map[string]any{"ocp": map[string]any{"sources": sources}}
}

// hashWithMetadata extends a content hash with the manifest metadata that is
// written into the bundle, or returns it unchanged if there is none.
func hashWithMetadata(hash string, metadata map[string]any) (string, error) {
	if len(metadata) == 0 {
		return hash, nil
	}
	buf, err := json.Marshal(metadata) // map keys are sorted, so this is deterministic
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(hash))
	h.Write([]byte{0})
	h.Write(buf)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// redactedRepoURL drops any user info embedded in a repository URL.
func redactedRepoURL(repo string) string {
	u, err := url.Parse(repo)
	if err != nil || u.User == nil {
		return repo
	}
	u.User = nil
	return u.String()
}
