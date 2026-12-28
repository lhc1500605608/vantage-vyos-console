//go:build !linux

package rescue

import (
	"context"
	"errors"
	"time"
)

var errRescueUnsupported = errors.New("rescue operation is not supported on this platform")

func pingFallback(context.Context, string, int, time.Duration, error) DiagResult {
	return DiagResult{Lines: []string{"PING: native probes require Linux"}}
}

func Traceroute(context.Context, string, int) DiagResult {
	return DiagResult{Lines: []string{"TRACEROUTE: native probes require Linux"}}
}

func Routes() DiagResult {
	return DiagResult{Lines: []string{"ROUTES: kernel routing table inspection requires Linux"}}
}

func Listening() DiagResult {
	return DiagResult{Lines: []string{"LISTEN: kernel socket inspection requires Linux"}}
}
