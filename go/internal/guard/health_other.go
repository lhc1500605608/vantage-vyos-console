//go:build !linux

package guard

import (
	"context"
	"errors"
	"time"
)

type SystemProbe struct{}

func NewSystemProbe() *SystemProbe { return &SystemProbe{} }

func InterfaceIPs(string) ([]string, error) {
	return nil, errors.New("interface inspection is Linux-only")
}

func (p *SystemProbe) Capture(context.Context, Config) (ProbeBaseline, error) {
	return ProbeBaseline{CapturedAt: time.Now().UTC()}, errors.New("system health probe is Linux-only")
}

func (p *SystemProbe) Check(context.Context, ProbeBaseline, Config) ProbeResult {
	return ProbeResult{CheckedAt: time.Now().UTC(), Detail: "system health probe is Linux-only"}
}
