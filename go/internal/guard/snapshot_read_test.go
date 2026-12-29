package guard

import (
	"strings"
	"testing"
	"time"

	"vantage/internal/vyos"
)

func TestReadSnapshotSelectsLatestOrNamed(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	base := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	snapA := vyos.Snapshot{Fingerprint: strings.Repeat("a", 64), ConfigNative: []byte("cfg A\n")}
	snapB := vyos.Snapshot{Fingerprint: strings.Repeat("b", 64), ConfigNative: []byte("cfg B\n")}
	infoA, err := store.Promote(snapA, "tx-read-a", base)
	if err != nil {
		t.Fatalf("Promote A: %v", err)
	}
	infoB, err := store.Promote(snapB, "tx-read-b", base.Add(time.Minute))
	if err != nil {
		t.Fatalf("Promote B: %v", err)
	}

	for _, name := range []string{"", "lkg.boot"} {
		info, data, err := store.ReadSnapshot(name)
		if err != nil {
			t.Fatalf("ReadSnapshot(%q): %v", name, err)
		}
		if info.Name != infoB.Name || info.Fingerprint != snapB.Fingerprint || string(data) != "cfg B\n" {
			t.Fatalf("ReadSnapshot(%q) = %+v %q, want latest B", name, info, data)
		}
	}

	info, data, err := store.ReadSnapshot(infoA.Name)
	if err != nil {
		t.Fatalf("ReadSnapshot(named): %v", err)
	}
	if info.Name != infoA.Name || info.Fingerprint != snapA.Fingerprint || string(data) != "cfg A\n" {
		t.Fatalf("ReadSnapshot(named) = %+v %q, want A", info, data)
	}
	if info.CreatedAt.IsZero() || info.TxID != "tx-read-a" {
		t.Fatalf("ReadSnapshot(named) lost manifest metadata: %+v", info)
	}

	// ReadSnapshot is read-only: the manifest and LKG pointer are unchanged.
	latest, _, err := store.Latest()
	if err != nil || latest.Name != infoB.Name || latest.Fingerprint != snapB.Fingerprint {
		t.Fatalf("ReadSnapshot changed the latest LKG: %+v err=%v", latest, err)
	}

	for _, bad := range []string{
		"../x", "evil", "lkg-x/../../b.boot", "tx-pre-abc.boot",
		"lkg-20260101T000000.000000000Z-doesnotexist.boot",
		" " + infoA.Name, infoA.Name + " ",
	} {
		if _, _, err := store.ReadSnapshot(bad); err == nil {
			t.Errorf("ReadSnapshot(%q) succeeded, want error", bad)
		}
	}
}

func TestReadSnapshotEmptyStore(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	if _, _, err := store.ReadSnapshot(""); err == nil || !strings.Contains(err.Error(), "no LKG snapshot") {
		t.Fatalf("empty store error = %v", err)
	}
}
