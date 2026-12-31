package hostfacts

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io/fs"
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

// Leases reads the configured Kea CSV and ISC dhcpd.leases databases
// (read-only) and returns every row that could be parsed. RemainingSeconds is
// computed against the collector clock.
func (c *Collector) Leases(ctx context.Context) LeaseFacts {
	return c.leasesAt(ctx, c.now())
}

func (c *Collector) leasesAt(ctx context.Context, now time.Time) LeaseFacts {
	facts := LeaseFacts{Items: []Lease{}}
	seenAddr := map[string]struct{}{}
	processFile := func(logical string, optional bool) {
		if err := ctx.Err(); err != nil {
			facts.Errors = appendError(facts.Errors, "dhcp leases: "+sanitizeLine(err.Error(), 80))
			return
		}
		if !isAbsoluteCleanPath(logical) {
			facts.Errors = appendError(facts.Errors, fmt.Sprintf("dhcp leases: invalid absolute path %q", sanitizeLine(logical, 120)))
			return
		}
		data, truncated, err := readFileLimited(c.fsys, strings.TrimPrefix(logical, "/"), MaxLeaseFileBytes)
		if err != nil {
			if optional && errors.Is(err, fs.ErrNotExist) {
				return
			}
			facts.Errors = appendError(facts.Errors, logical+": "+fsErrorText(err))
			return
		}
		if truncated {
			facts.Truncated = true
		}
		var (
			items []Lease
			perr  error
		)
		if isISCLeaseSource(logical, data) {
			items, perr = parseISCLeases(data, logical, now)
		} else {
			items, perr = parseKeaLeases(data, logical, now, truncated)
		}
		if perr != nil {
			facts.Errors = appendError(facts.Errors, logical+": "+sanitizeLine(perr.Error(), 160))
			return
		}
		facts.Available = true
		if len(items) == 0 {
			return
		}
		for _, item := range items {
			key := item.Family + "|" + item.Address
			if _, dup := seenAddr[key]; dup {
				continue
			}
			if len(facts.Items) >= MaxLeases {
				facts.Truncated = true
				break
			}
			seenAddr[key] = struct{}{}
			facts.Items = append(facts.Items, item)
		}
	}

	for _, logical := range c.leaseFiles {
		processFile(logical, false)
	}
	for _, logical := range c.extraLeaseFiles {
		processFile(logical, true)
	}
	// If any lease file succeeded (e.g. ISC or /config/dhcp on VyOS 1.4/1.5),
	// drop pure not-found errors from absent primary default paths so healthy
	// hosts do not show spurious lease errors.
	if facts.Available && len(c.extraLeaseFiles) > 0 && len(facts.Errors) > 0 {
		filtered := facts.Errors[:0]
		for _, msg := range facts.Errors {
			if strings.HasSuffix(msg, ": not found") {
				continue
			}
			filtered = append(filtered, msg)
		}
		facts.Errors = filtered
		if len(facts.Errors) == 0 {
			facts.Errors = nil
		}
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

func isISCLeaseSource(logical string, data []byte) bool {
	lower := strings.ToLower(logical)
	if strings.HasSuffix(lower, ".leases") || strings.Contains(lower, "dhcpd.leases") {
		return true
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, utf8BOM))
	if bytes.HasPrefix(trimmed, []byte("lease ")) {
		return true
	}
	return bytes.Contains(trimmed[:min(len(trimmed), 512)], []byte("dhcpd.leases"))
}

// parseISCLeases parses an ISC dhcpd.leases file (VyOS 1.4 and earlier).
// ISC lease files are append-only logs; later `lease <ip> { ... }` blocks
// supersede earlier declarations for the same IP address.
func parseISCLeases(data []byte, source string, now time.Time) ([]Lease, error) {
	data = bytes.TrimPrefix(data, utf8BOM)
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	nowUnix := now.Unix()

	byIP := map[string]Lease{}
	order := []string{}
	var current *Lease
	var startsUnix int64
	var hasStarts bool

	flushCurrent := func() {
		if current == nil {
			return
		}
		if current.State == "" {
			if current.Expire != nil && *current.Expire > 0 && *current.Expire <= nowUnix {
				current.State = LeaseStateExpired
				code := 2
				current.StateCode = &code
			} else {
				current.State = LeaseStateActive
				code := 0
				current.StateCode = &code
			}
		}
		if hasStarts && current.Expire != nil && *current.Expire > startsUnix {
			v := uint64(*current.Expire - startsUnix)
			current.ValidLifetimeSeconds = &v
		}
		if _, exists := byIP[current.Address]; !exists {
			order = append(order, current.Address)
		}
		byIP[current.Address] = *current
		current = nil
		startsUnix = 0
		hasStarts = false
	}

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if current == nil {
			if strings.HasPrefix(line, "lease ") && strings.HasSuffix(line, "{") {
				ipToken := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "lease "), "{"))
				if addr, fam, ok := canonicalIP(ipToken); ok {
					current = &Lease{
						Address: addr,
						Family:  fam,
						Source:  source,
					}
				}
			}
			continue
		}
		if line == "}" {
			flushCurrent()
			continue
		}
		stmt := strings.TrimSpace(strings.TrimSuffix(line, ";"))
		switch {
		case strings.HasPrefix(stmt, "hardware ethernet "):
			macRaw := strings.TrimSpace(strings.TrimPrefix(stmt, "hardware ethernet "))
			if mac, ok := normalizeMAC(macRaw); ok {
				current.HWAddr = mac
			} else {
				current.HWAddr = macRaw
			}
		case strings.HasPrefix(stmt, "client-hostname "):
			current.Hostname = strings.Trim(strings.TrimSpace(strings.TrimPrefix(stmt, "client-hostname ")), "\"")
		case strings.HasPrefix(stmt, "uid "):
			current.ClientID = strings.Trim(strings.TrimSpace(strings.TrimPrefix(stmt, "uid ")), "\"")
		case strings.HasPrefix(stmt, "starts "):
			if ts, ok := parseISCTimestamp(strings.TrimPrefix(stmt, "starts ")); ok {
				startsUnix = ts
				hasStarts = true
				cltt := ts
				current.Cltt = &cltt
			}
		case strings.HasPrefix(stmt, "ends "):
			if ts, ok := parseISCTimestamp(strings.TrimPrefix(stmt, "ends ")); ok {
				exp := ts
				current.Expire = &exp
				rem := exp - nowUnix
				current.RemainingSeconds = &rem
				if exp <= math.MaxInt64/1000 {
					ms := exp * 1000
					current.ExpiresAt = &ms
				}
			}
		case strings.HasPrefix(stmt, "binding state "):
			st := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(stmt, "binding state ")))
			switch st {
			case "active":
				code := 0
				current.State = LeaseStateActive
				current.StateCode = &code
			case "free", "expired", "released", "backup":
				code := 2
				current.State = LeaseStateExpired
				current.StateCode = &code
			case "abandoned":
				code := 1
				current.State = LeaseStateDeclined
				current.StateCode = &code
			default:
				current.State = LeaseStateUnknown
				current.StateCode = nil
			}
		}
	}

	items := make([]Lease, 0, len(order))
	for _, addr := range order {
		items = append(items, byIP[addr])
	}
	return items, nil
}

// parseISCTimestamp parses ISC lease timestamps like "4 2026/12/31 14:30:00" (UTC).
func parseISCTimestamp(raw string) (int64, bool) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 || strings.EqualFold(fields[0], "never") {
		return 0, false
	}
	var dateStr, timeStr string
	if len(fields) >= 3 && len(fields[0]) == 1 && fields[0][0] >= '0' && fields[0][0] <= '6' {
		dateStr, timeStr = fields[1], fields[2]
	} else if len(fields) >= 2 {
		dateStr, timeStr = fields[0], fields[1]
	} else {
		return 0, false
	}
	parsed, err := time.Parse("2006/01/02 15:04:05", dateStr+" "+timeStr)
	if err != nil {
		return 0, false
	}
	return parsed.UTC().Unix(), true
}
