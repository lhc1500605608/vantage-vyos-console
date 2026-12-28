//go:build !windows

package containers

import (
	"context"
	"fmt"
	"net"
)

func dialNamedPipe(_ context.Context, pipePath string) (net.Conn, error) {
	return nil, fmt.Errorf("npipe endpoint %q is only supported on Windows", pipePath)
}
