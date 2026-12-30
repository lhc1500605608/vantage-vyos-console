package httpapi

import "context"

// ClientIdentity is the minimal discovered-client snapshot shared with modules that bind a
// saved configuration item to a client (Wake-on-LAN targets). It holds no credentials.
type ClientIdentity struct {
	ID        string
	Name      string
	MAC       string
	IP        string
	Interface string
}

// ClientDirectoryFunc lists the clients currently discovered by the router module.
type ClientDirectoryFunc func(ctx context.Context) ([]ClientIdentity, error)
