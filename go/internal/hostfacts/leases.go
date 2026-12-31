package hostfacts

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// maxLeaseLineBytes caps a single CSV line; longer lines are skipped as
	// malformed instead of being buffered without bound.
	maxLeaseLineBytes = 32 << 10
	// maxLeaseColumns caps the header width accepted.
	maxLeaseColumns = 64
)

var utf8BOM = []byte{0xef, 0xbb, 0xbf}

// Leases reads the configured Kea memfile CSV lease databases (read-only) and
// returns every row that could be parsed. RemainingSeconds is computed against
// the collector clock.
func (c *Collector) Leases(ctx context.Context) LeaseFacts {
	return c.leasesAt(ctx, c.now())
}

func (c *Collector) leasesAt(ctx context.Context, now time.Time) LeaseFacts {
	facts := LeaseFacts{Items: []Lease{}}
	for _, logical := range c.leaseFiles {
		if err := ctx.Err(); err != nil {
			facts.Errors = appendError(facts.Errors, "kea leases: "+sanitizeLine(err.Error(), 80))
			break
		}
		if !isAbsoluteCleanPath(logical) {
			facts.Errors = appendError(facts.Errors, fmt.Sprintf("kea leases: invalid absolute path %q", sanitizeLine(logical, 120)))
			continue
		}
		data, truncated, err := readFileLimited(c.fsys, strings.TrimPrefix(logical, "/"), MaxLeaseFileBytes)
		if err != nil {
			facts.Errors = appendError(facts.Errors, logical+": "+fsErrorText(err))
			continue
		}
		if truncated {
			facts.Truncated = true
		}
		items, perr := parseKeaLeases(data, logical, now, truncated)
		if perr != nil {
			facts.Errors = appendError(facts.Errors, logical+": "+sanitizeLine(perr.Error(), 160))
			continue
		}
		facts.Available = true
		if len(items) == 0 {
			continue
		}
		remaining := MaxLeases - len(facts.Items)
		if remaining <= 0 {
			facts.Truncated = true
			continue
		}
		if len(items) > remaining {
			items = items[:remaining]
			facts.Truncated = true
		}
		facts.Items = append(facts.Items, items...)
	}
	sort.SliceStable(facts.Items, func(i, j int) bool {
		a, b := &facts.Items[i], &facts.Items[j]
		if a.Family != b.Family {
			return familyRank(a.Family) < familyRank(b.Family)
		}
		ai, aerr := netip.ParseAddr(a.Address)
		bi, berr := netip.ParseAddr(b.Address)
		if aerr == nil && berr == nil && ai != bi {
			return ai.Less(bi)
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		return a.Source < b.Source
	})
	if facts.Items == nil {
		facts.Items = []Lease{}
	}
	return facts
}

// parseKeaLeases parses one Kea memfile CSV file. The header row is mandatory
// and columns are addressed by name, so both kea-leases4.csv (hwaddr,
// client_id) and kea-leases6.csv (duid, hwaddr) layouts are supported, as are
// files with or without state/cltt columns. A malformed data row is skipped
// without losing the remaining rows.
func parseKeaLeases(data []byte, source string, now time.Time, fileTruncated bool) ([]Lease, error) {
	if fileTruncated {
		if len(data) == 0 || data[len(data)-1] != '\n' {
			cut := bytes.LastIndexByte(data, '\n')
			if cut < 0 {
				return nil, fmt.Errorf("file exceeded %d bytes before the header line", MaxLeaseFileBytes)
			}
			data = data[:cut]
		}
	}
	data = bytes.TrimPrefix(data, utf8BOM)
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	columns := map[string]int{}
	headerSeen := false
	headerWidth := 0
	items := []Lease{}
	nowUnix := now.Unix()

	for _, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !headerSeen {
			if len(line) > maxLeaseLineBytes {
				return nil, fmt.Errorf("header line exceeds %d bytes", maxLeaseLineBytes)
			}
			record, err := parseCSVLine(line)
			if err != nil {
				return nil, fmt.Errorf("invalid header: %v", err)
			}
			if len(record) == 0 || len(record) > maxLeaseColumns {
				return nil, fmt.Errorf("invalid header width %d", len(record))
			}
			for idx, name := range record {
				key := normalizeColumnName(name)
				if key == "" {
					continue
				}
				if _, exists := columns[key]; !exists {
					columns[key] = idx
				}
			}
			if _, ok := columns["address"]; !ok {
				return nil, fmt.Errorf("missing 'address' column in header")
			}
			headerSeen = true
			headerWidth = len(record)
			continue
		}
		if len(line) > maxLeaseLineBytes {
			continue
		}
		record, err := parseCSVLine(line)
		if err != nil || len(record) > headerWidth {
			// Malformed quoting or more fields than the header describes.
			continue
		}
		// Tolerate omitted trailing empty fields.
		for len(record) < headerWidth {
			record = append(record, "")
		}
		if lease, ok := parseLeaseRecord(record, columns, source, nowUnix); ok {
			items = append(items, lease)
		}
	}
	if !headerSeen {
		if len(bytes.TrimSpace(data)) == 0 {
			return nil, fmt.Errorf("empty lease file (no header)")
		}
		return nil, fmt.Errorf("missing lease header line")
	}
	return items, nil
}

func normalizeColumnName(name string) string {
	key := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "\ufeff")))
	key = strings.ReplaceAll(key, "-", "_")
	return key
}

func parseCSVLine(line string) ([]string, error) {
	reader := csv.NewReader(strings.NewReader(line))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	record, err := reader.Read()
	if err != nil {
		return nil, err
	}
	return record, nil
}

func parseLeaseRecord(record []string, columns map[string]int, source string, nowUnix int64) (Lease, bool) {
	field := func(names ...string) string {
		for _, name := range names {
			if idx, ok := columns[name]; ok && idx < len(record) {
				return strings.TrimSpace(record[idx])
			}
		}
		return ""
	}
	rawAddress := field("address")
	address, family, ok := canonicalIP(rawAddress)
	if !ok {
		return Lease{}, false
	}
	lease := Lease{
		Address:  address,
		Family:   family,
		ClientID: field("client_id"),
		DUID:     field("duid"),
		Hostname: field("hostname"),
		SubnetID: field("subnet_id"),
		PoolID:   field("pool_id"),
		Source:   source,
	}
	if rawHW := field("hwaddr"); rawHW != "" {
		if mac, ok := normalizeMAC(rawHW); ok {
			lease.HWAddr = mac
		} else {
			lease.HWAddr = rawHW
		}
	}
	if valid, ok := parseUintField(field("valid_lifetime")); ok {
		lease.ValidLifetimeSeconds = &valid
	}
	if cltt, ok := parseUintField(field("cltt")); ok && cltt <= math.MaxInt64 {
		v := int64(cltt)
		lease.Cltt = &v
	}
	// Kea's state column is optional; absent or empty means the default state
	// 0 (normal active lease).
	stateCode := 0
	stateName := LeaseStateActive
	stateText := field("state")
	if stateText != "" {
		if parsed, err := strconv.Atoi(stateText); err == nil {
			stateCode = parsed
			stateName = leaseStateName(parsed)
		} else {
			stateName = LeaseStateUnknown
			lease.State = stateName
			lease.StateCode = nil
		}
	}
	if lease.State == "" {
		lease.State = stateName
		lease.StateCode = &stateCode
	}
	if expire, ok := parseUintField(field("expire")); ok && expire <= math.MaxInt64 {
		expireSeconds := int64(expire)
		lease.Expire = &expireSeconds
		if expireSeconds > 0 {
			remaining := expireSeconds - nowUnix
			lease.RemainingSeconds = &remaining
			if expireSeconds <= math.MaxInt64/1000 {
				expiresAt := expireSeconds * 1000
				lease.ExpiresAt = &expiresAt
			}
		}
	}
	return lease, true
}

func leaseStateName(code int) string {
	switch code {
	case 0:
		return LeaseStateActive
	case 1:
		return LeaseStateDeclined
	case 2:
		return LeaseStateExpired
	}
	return LeaseStateUnknown
}

func parseUintField(value string) (uint64, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}
