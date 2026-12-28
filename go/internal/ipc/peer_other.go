//go:build !linux

package ipc

import (
	"errors"
	"net"
)

func PeerCredentials(net.Conn) (Peer, error) {
	return Peer{}, errors.New("SO_PEERCRED is only available on Linux")
}
