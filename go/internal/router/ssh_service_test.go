package router

import (
	"strings"
	"testing"

	"vantage/internal/hostfacts"
)

func TestSSHServicePrefersActiveVyOSInstance(t *testing.T) {
	var snap hostfacts.Snapshot
	snap.Health.Services.Available = true
	snap.Health.Services.Items = []hostfacts.ServiceFact{
		{Unit: "ssh.service", LoadState: "loaded", ActiveState: "inactive", SubState: "dead", Status: hostfacts.ServiceStopped},
		{Unit: "ssh@default.service", LoadState: "loaded", ActiveState: "active", SubState: "running", Status: hostfacts.ServiceRunning},
	}
	status, detail := sshServiceStatus(snap, true)
	if status != "running" || !strings.Contains(detail, "ssh@default.service") {
		t.Fatalf("active VyOS SSH instance misreported: status=%s detail=%s", status, detail)
	}
	// Template-only fixtures remain compatible.
	snap.Health.Services.Items = snap.Health.Services.Items[:1]
	status, detail = sshServiceStatus(snap, true)
	if status != "stopped" || !strings.Contains(detail, "ssh.service") {
		t.Fatalf("template-only SSH status changed: status=%s detail=%s", status, detail)
	}
}
