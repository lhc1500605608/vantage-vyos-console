package ipc

import (
	"fmt"
	"os/user"
	"strconv"
	"strings"
)

func LookupUID(name string) (uint32, bool) {
	entry, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(entry.Uid, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

func LookupGID(groupName string) (int, bool) {
	entry, err := user.LookupGroup(groupName)
	if err != nil {
		return -1, false
	}
	n, err := strconv.ParseInt(entry.Gid, 10, 32)
	if err != nil || n < 0 {
		return -1, false
	}
	return int(n), true
}

// LookupUserPrimaryGID is a fallback for minimal VyOS images where a service
// user exists without a same-named group (for example vyos:users).
func LookupUserPrimaryGID(name string) (int, bool) {
	entry, err := user.Lookup(name)
	if err != nil {
		return -1, false
	}
	n, err := strconv.ParseInt(entry.Gid, 10, 32)
	if err != nil || n < 0 {
		return -1, false
	}
	return int(n), true
}

// LookupPrimaryGIDByUID lets a lab override such as VANTAGE_GUARD_API_UIDS=1002
// bind the API socket to that account's primary group when no vantage-api group
// exists yet. Peer authorization still checks the exact UID allowlist.
func LookupPrimaryGIDByUID(uid uint32) (int, bool) {
	entry, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return -1, false
	}
	n, err := strconv.ParseInt(entry.Gid, 10, 32)
	if err != nil || n < 0 {
		return -1, false
	}
	return int(n), true
}

func ParseUIDList(raw string) ([]uint32, error) {
	out := []uint32{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid uid %q", part)
		}
		out = append(out, uint32(n))
	}
	return out, nil
}
