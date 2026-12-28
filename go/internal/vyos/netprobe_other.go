//go:build !linux

package vyos

import (
	"context"
	"time"
)

type PingResult struct {
	Host      string
	Address   string
	Sent      int
	Received  int
	RTTs      []time.Duration
	Min       time.Duration
	Avg       time.Duration
	Max       time.Duration
	LostCount int
}

func PingHost(context.Context, string, int, time.Duration) (PingResult, error) {
	return PingResult{}, ErrUnsupported
}
