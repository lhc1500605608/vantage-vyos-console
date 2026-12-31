package rescue

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vantage/internal/guard"
	"vantage/internal/vyos"
)

// Direct performs offline rescue against the local snapshot store and vbash.
// It never opens sockets and only writes VyOS when running as root.
type Direct struct {
	Cfg     guard.Config
	Store   *guard.Store
	Backend vyos.Backend
}

func NewDirect(cfg guard.Config) (*Direct, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	store, err := guard.OpenStoreExisting(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	return &Direct{Cfg: cfg, Store: store, Backend: vyos.NewLinuxBackend("/usr/bin/vbash")}, nil
}

func (d *Direct) Journal() (guard.Journal, bool, error) {
	return d.Store.LoadJournal()
}

func (d *Direct) Snapshots() ([]guard.SnapshotInfo, error) {
	return d.Store.List()
}

func (d *Direct) Capture(ctx context.Context) (vyos.Snapshot, error) {
	return d.Backend.Capture(ctx)
}

func (d *Direct) requireRoot(operation string) error {
	if !IsRoot() {
		return fmt.Errorf("%s requires root privileges (run as root, for example with sudo); no changes were made", operation)
	}
	return nil
}

func verifierFingerprint(ctx context.Context, backend vyos.Backend, expected string) bool {
	fpCapturer, hasFastFP := backend.(vyos.FingerprintCapturer)
	for attempt := 0; attempt < 4; attempt++ {
		var fp string
		var err error
		if hasFastFP {
			fp, err = fpCapturer.CaptureFingerprint(ctx)
		} else {
			var snapshot vyos.Snapshot
			snapshot, err = backend.Capture(ctx)
			fp = snapshot.Fingerprint
		}
		if err == nil && fp == expected {
			return true
		}
		if attempt < 3 {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	return false
}

// RestoreLKG is the offline counterpart of guardd's admin restore-lkg. It
// verifies the target fingerprint before sending confirm, then persists it.
func (d *Direct) RestoreLKG(ctx context.Context, requested ...string) (guard.RestoreResult, error) {
	if err := d.requireRoot("offline LKG restore"); err != nil {
		return guard.RestoreResult{}, err
	}
	info, _, err := d.Store.Latest()
	if err != nil {
		return guard.RestoreResult{}, fmt.Errorf("no LKG snapshot is available: %w", err)
	}
	if len(requested) > 0 && requested[0] != "" && requested[0] != "lkg.boot" {
		wanted := filepath.Base(requested[0])
		found := false
		if list, listErr := d.Store.List(); listErr == nil {
			for _, candidate := range list {
				if candidate.Name == wanted {
					info = candidate
					found = true
					break
				}
			}
		}
		if !found {
			return guard.RestoreResult{}, errors.New("requested LKG snapshot is not in the retained snapshot list")
		}
	}
	if info.Fingerprint == "" {
		return guard.RestoreResult{}, errors.New("LKG snapshot has no recorded fingerprint; refusing to restore unverifiable configuration")
	}
	path := filepath.Join(d.Store.SnapshotsDir, info.Name)
	loadErr := d.Backend.LoadCommit(ctx, path)
	if !verifierFingerprint(ctx, d.Backend, info.Fingerprint) {
		message := "running configuration did not match the LKG fingerprint; native confirm was NOT sent"
		if loadErr != nil {
			message += ": " + loadErr.Error()
		}
		return guard.RestoreResult{}, errors.New(message)
	}
	if err := d.Backend.Confirm(ctx); err != nil {
		return guard.RestoreResult{}, fmt.Errorf("LKG loaded and verified, but native confirm failed: %w", err)
	}
	if err := d.Backend.Save(ctx); err != nil {
		return guard.RestoreResult{}, fmt.Errorf("LKG loaded, verified and confirmed, but saving startup configuration failed: %w", err)
	}
	return guard.RestoreResult{SnapshotName: info.Name, Fingerprint: info.Fingerprint, Saved: true, State: guard.StateRolledBack}, nil
}

func (d *Direct) AdoptBaseline(ctx context.Context) (guard.SnapshotInfo, error) {
	if err := d.requireRoot("adopting a baseline"); err != nil {
		return guard.SnapshotInfo{}, err
	}
	journal, exists, err := d.Store.LoadJournal()
	if err != nil {
		return guard.SnapshotInfo{}, err
	}
	if exists && journal.IsActive() {
		return guard.SnapshotInfo{}, errors.New("guardd WAL shows an active transaction; use guardd rollback/confirm or offline Restore LKG instead of adopting a baseline")
	}
	snapshot, err := d.Backend.Capture(ctx)
	if err != nil {
		return guard.SnapshotInfo{}, fmt.Errorf("capture running configuration: %w", err)
	}
	if len(snapshot.Loadable()) == 0 || snapshot.Fingerprint == "" {
		return guard.SnapshotInfo{}, errors.New("running configuration capture was empty")
	}
	nonce := make([]byte, 6)
	if _, err := rand.Read(nonce); err != nil {
		return guard.SnapshotInfo{}, err
	}
	txID := "adopt-" + fmt.Sprintf("%x", nonce)
	return d.Store.Promote(snapshot, txID, time.Now().UTC())
}

func (d *Direct) Diff(ctx context.Context, name string) (guard.DiffResult, error) {
	info, _, err := d.Store.Latest()
	if err != nil {
		return guard.DiffResult{}, fmt.Errorf("no LKG snapshot is available: %w", err)
	}
	expected := info.Fingerprint
	if name != "" {
		name = filepath.Base(name)
		expected = d.Store.FingerprintFor(name)
		for _, candidate := range mustSnapshots(d) {
			if candidate.Name == name && candidate.Fingerprint != "" {
				expected = candidate.Fingerprint
				break
			}
		}
	} else {
		name = info.Name
	}
	target, err := d.Store.ReadLKGCommands(name)
	if err != nil {
		return guard.DiffResult{}, fmt.Errorf("snapshot diff preview is unavailable: %w", err)
	}
	current, err := d.Backend.Capture(ctx)
	if err != nil {
		return guard.DiffResult{}, fmt.Errorf("capture current configuration: %w", err)
	}
	lines, truncated := guard.RedactedSetDiff(current.Commands, target)
	text := "(no configuration differences)"
	if len(lines) > 0 {
		text = strings.Join(lines, "\n")
	}
	if truncated {
		text += "\n... diff truncated at 300 lines ..."
	}
	return guard.DiffResult{SnapshotName: name, TargetFingerprint: expected, CurrentFingerprint: current.Fingerprint, Text: text, Truncated: truncated}, nil
}

func mustSnapshots(d *Direct) []guard.SnapshotInfo {
	list, err := d.Store.List()
	if err != nil {
		return nil
	}
	return list
}

func (d *Direct) rescueEngine() (*guard.Engine, error) {
	bootID, err := guard.ReadBootID()
	if err != nil {
		hostname, _ := os.Hostname()
		bootID = "offline-" + hostname
	}
	return guard.NewEngine(d.Cfg, d.Backend, d.Store, guard.NewSystemProbe(), guard.Options{BootID: bootID})
}

func (d *Direct) RescueAllowManagement(ctx context.Context) (guard.RescueResult, error) {
	if err := d.requireRoot("offline emergency management access"); err != nil {
		return guard.RescueResult{}, err
	}
	engine, err := d.rescueEngine()
	if err != nil {
		return guard.RescueResult{}, err
	}
	return engine.RescueAllowManagement(ctx)
}

func (d *Direct) RescueCloseManagement(ctx context.Context) (guard.RescueResult, error) {
	if err := d.requireRoot("offline emergency access close"); err != nil {
		return guard.RescueResult{}, err
	}
	engine, err := d.rescueEngine()
	if err != nil {
		return guard.RescueResult{}, err
	}
	return engine.RescueCloseManagement(ctx)
}
