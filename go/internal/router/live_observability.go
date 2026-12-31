package router

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"vantage/internal/changes"
	"vantage/internal/hostfacts"
)

// This file adapts the read-only hostfacts collector to the live API: it
// merges runtime interface state with the VyOS configuration, exposes the
// actual kernel routing table, derives host health and service status, turns
// Kea leases plus ARP/NDP neighbours into online endpoints and performs a
// bounded active DNS probe for plain-IP upstreams.
//
// Nothing in here writes to the router. Missing data is always nil/unknown or
// an explicit error, never a fabricated zero.

// FactsProvider is the read-only host observation source used by LiveService.
// *hostfacts.Collector implements it.
type FactsProvider interface {
	Snapshot(ctx context.Context) hostfacts.Snapshot
}

var _ FactsProvider = (*hostfacts.Collector)(nil)

// DNSProbeFunc performs one resolution against a plain-IP DNS server. It is
// injectable so tests never touch the network.
type DNSProbeFunc func(ctx context.Context, server string) error

const (
	defaultFactsTTL        = 2 * time.Second
	defaultFactsTimeout    = 4 * time.Second
	defaultDNSProbeTimeout = 1200 * time.Millisecond
	defaultDNSProbeTTL     = 60 * time.Second
	defaultDNSProbeHost    = "example.com"
	maxDNSProbeConcurrency = 4
	// dnsProbeDetailMax bounds probe error text echoed to the API.
	dnsProbeDetailMax = 160
)

// LiveObservabilityOptions configures the runtime-observation layer. It is
// populated from LiveOptions; tests use the same fields to inject fakes.
type LiveObservabilityOptions struct {
	Facts           FactsProvider
	FactsTTL        time.Duration
	FactsTimeout    time.Duration
	DNSProbe        DNSProbeFunc
	DNSProbeTimeout time.Duration
	DNSProbeTTL     time.Duration
	DNSProbeHost    string
}

type factsCacheEntry struct {
	snapshot hostfacts.Snapshot
	rates    map[string]hostfacts.InterfaceRate
	cachedAt time.Time
}

type dnsProbeResult struct {
	status    string
	latencyMs *int64
	detail    *string
	checkedAt time.Time
}

type observability struct {
	facts           FactsProvider
	guardObs        PrivilegedObsProvider
	factsTTL        time.Duration
	factsTimeout    time.Duration
	dnsProbe        DNSProbeFunc
	dnsProbeTimeout time.Duration
	dnsProbeTTL     time.Duration
	dnsProbeHost    string
	now             func() time.Time

	factsMu    sync.Mutex
	factsCache *factsCacheEntry
	factsPrev  *hostfacts.Snapshot

	dnsMu    sync.Mutex
	dnsCache map[string]dnsProbeResult
}

func newObservability(opts LiveOptions, clock func() time.Time) *observability {
	o := &observability{
		facts:           opts.Facts,
		factsTTL:        opts.FactsTTL,
		factsTimeout:    opts.FactsTimeout,
		dnsProbe:        opts.DNSProbe,
		dnsProbeTimeout: opts.DNSProbeTimeout,
		dnsProbeTTL:     opts.DNSProbeTTL,
		dnsProbeHost:    strings.TrimSpace(opts.DNSProbeHost),
		now:             clock,
		dnsCache:        map[string]dnsProbeResult{},
	}
	if o.factsTTL <= 0 {
		o.factsTTL = defaultFactsTTL
	}
	if o.factsTimeout <= 0 {
		o.factsTimeout = defaultFactsTimeout
	}
	if o.dnsProbeTimeout <= 0 {
		o.dnsProbeTimeout = defaultDNSProbeTimeout
	}
	if o.dnsProbeTimeout > 5*time.Second {
		o.dnsProbeTimeout = 5 * time.Second
	}
	if o.dnsProbeTTL <= 0 {
		o.dnsProbeTTL = defaultDNSProbeTTL
	}
	if o.dnsProbeHost == "" {
		o.dnsProbeHost = defaultDNSProbeHost
	}
	if o.dnsProbe == nil {
		o.dnsProbe = systemDNSProbe(o.dnsProbeHost)
	}
	return o
}

// observe returns the host snapshot (served from a short bounded cache and
// refreshed under a hard timeout) plus per-interface rates derived from the
// previous snapshot. available is false only when no collector is configured.
func (o *observability) observe(ctx context.Context) (hostfacts.Snapshot, bool, map[string]hostfacts.InterfaceRate) {
	if o == nil || o.facts == nil {
		return hostfacts.Snapshot{}, false, nil
	}
	o.factsMu.Lock()
	defer o.factsMu.Unlock()
	now := o.now()
	if o.factsCache != nil {
		elapsed := now.Sub(o.factsCache.cachedAt)
		if elapsed >= 0 && elapsed < o.factsTTL {
			return o.factsCache.snapshot, true, o.factsCache.rates
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, o.factsTimeout)
	defer cancel()
	snapshot := o.facts.Snapshot(reqCtx)
	// When local unprivileged lease reading failed (e.g. /config/dhcp is owned
	// by _kea:vyattacfg), hydrate leases transparently via guardd's read-only
	// privileged host-obs IPC if available.
	if !snapshot.Leases.Available && o.guardObs != nil {
		if privSnap, err := o.guardObs.HostObs(reqCtx); err == nil && privSnap != nil && privSnap.Leases.Available {
			snapshot.Leases = privSnap.Leases
		}
	}
	rates := map[string]hostfacts.InterfaceRate{}
	if o.factsPrev != nil {
		for _, rate := range hostfacts.ComputeInterfaceRates(*o.factsPrev, snapshot) {
			rates[rate.Name] = rate
		}
	}
	prev := snapshot
	o.factsPrev = &prev
	o.factsCache = &factsCacheEntry{snapshot: snapshot, rates: rates, cachedAt: now}
	return snapshot, true, rates
}

// ---------------------------------------------------------------------------
// Interfaces
// ---------------------------------------------------------------------------

// mergeInterfaces combines the VyOS configuration view with the runtime view.
// Configured interfaces keep their legacy order; runtime-only interfaces
// (tailscale0, veth/podman bridges, ...) are appended sorted by name.
func mergeInterfaces(configured []changes.InterfaceInfo, snap hostfacts.Snapshot, haveFacts bool, rates map[string]hostfacts.InterfaceRate) []InterfaceInfo {
	runtimeAvailable := haveFacts && snap.Interfaces.Available
	runtimeByName := map[string]*hostfacts.Interface{}
	if runtimeAvailable {
		for i := range snap.Interfaces.Items {
			item := &snap.Interfaces.Items[i]
			if item.Name != "" {
				runtimeByName[item.Name] = item
			}
		}
	}
	out := make([]InterfaceInfo, 0, len(configured)+len(snap.Interfaces.Items))
	seen := make(map[string]bool, len(configured))
	for _, cfg := range configured {
		seen[cfg.Name] = true
		info := InterfaceInfo{
			InterfaceInfo:       cfg,
			Configured:          true,
			ConfiguredAddresses: append([]string{}, cfg.Addresses...),
			RuntimeAddresses:    []InterfaceAddress{},
			ConfiguredMac:       cfg.Mac,
		}
		if info.ConfiguredAddresses == nil {
			info.ConfiguredAddresses = []string{}
		}
		if info.InterfaceInfo.Addresses == nil {
			info.InterfaceInfo.Addresses = []string{}
		}
		if !runtimeAvailable {
			info.Origin = "unknown"
			info.AddressesSource = configuredAddressesSource(info.ConfiguredAddresses)
			out = append(out, info)
			continue
		}
		runtime := runtimeByName[cfg.Name]
		if runtime == nil {
			// Configured but not present in the kernel: keep the configuration
			// view, clearly marked as config-only.
			info.RuntimeAvailable = true
			info.Origin = "config-only"
			info.AddressesSource = configuredAddressesSource(info.ConfiguredAddresses)
			out = append(out, info)
			continue
		}
		info.Origin = "config+runtime"
		applyRuntimeInterface(&info, runtime, rates[runtime.Name])
		out = append(out, info)
	}
	if runtimeAvailable {
		runtimeOnly := make([]*hostfacts.Interface, 0, len(snap.Interfaces.Items))
		for i := range snap.Interfaces.Items {
			item := &snap.Interfaces.Items[i]
			if item.Name == "" || seen[item.Name] {
				continue
			}
			runtimeOnly = append(runtimeOnly, item)
		}
		sort.SliceStable(runtimeOnly, func(i, j int) bool { return runtimeOnly[i].Name < runtimeOnly[j].Name })
		for _, runtime := range runtimeOnly {
			info := InterfaceInfo{
				InterfaceInfo: changes.InterfaceInfo{
					Name: runtime.Name, Type: runtimeInterfaceType(runtime), Description: "",
					Addresses: []string{}, Mac: nil, MTU: 0, SpeedMbps: nil,
					AdminUp: runtime.AdminUp, OperStatus: "unknown",
				},
				Configured:          false,
				RuntimePresent:      true,
				RuntimeAvailable:    true,
				Origin:              "runtime-only",
				ConfiguredAddresses: []string{},
				RuntimeAddresses:    []InterfaceAddress{},
			}
			applyRuntimeInterface(&info, runtime, rates[runtime.Name])
			out = append(out, info)
		}
	}
	return out
}

func configuredAddressesSource(addresses []string) string {
	if len(addresses) > 0 {
		return "config"
	}
	return "none"
}

func applyRuntimeInterface(info *InterfaceInfo, runtime *hostfacts.Interface, rate hostfacts.InterfaceRate) {
	info.RuntimePresent = true
	info.RuntimeAvailable = true
	addresses := make([]InterfaceAddress, 0, len(runtime.Addresses))
	cidrs := make([]string, 0, len(runtime.Addresses))
	for _, address := range runtime.Addresses {
		converted := interfaceAddressFrom(address)
		addresses = append(addresses, converted)
		if converted.CIDR != "" {
			cidrs = append(cidrs, converted.CIDR)
		}
	}
	info.RuntimeAddresses = addresses
	info.Addresses = cidrs
	if len(cidrs) > 0 {
		info.AddressesSource = "runtime"
	} else {
		info.AddressesSource = "none"
	}
	if runtime.MAC != "" {
		mac := runtime.MAC
		info.Mac = &mac
	}
	if info.Mac == nil {
		info.Mac = info.ConfiguredMac
	}
	if runtime.OperState != "" {
		state := strings.ToLower(strings.TrimSpace(runtime.OperState))
		info.OperState = &state
	}
	info.Carrier = copyBoolPtr(runtime.Carrier)
	info.LowerUp = copyBoolPtr(runtime.LowerUp)
	if runtime.MTU != nil {
		mtu := *runtime.MTU
		info.RuntimeMTU = &mtu
		info.MTU = mtu
	}
	info.AdminUp = runtime.AdminUp
	info.OperStatus = deriveOperStatus(runtime)
	if runtime.Master != "" {
		master := runtime.Master
		info.Master = &master
	}
	if runtime.Kind != "" {
		kind := runtime.Kind
		info.Kind = &kind
	}
	if runtime.Stats != nil {
		stats := runtime.Stats
		info.RxBytes = floatPtrFromUint(stats.RxBytes)
		info.TxBytes = floatPtrFromUint(stats.TxBytes)
		info.RxErrors = int64PtrFromUint(stats.RxErrors)
		info.TxErrors = int64PtrFromUint(stats.TxErrors)
		info.RxPackets = int64PtrFromUint(stats.RxPackets)
		info.TxPackets = int64PtrFromUint(stats.TxPackets)
		info.RxDrops = int64PtrFromUint(stats.RxDropped)
		info.TxDrops = int64PtrFromUint(stats.TxDropped)
		info.RxOverrun = int64PtrFromUint(stats.RxOverrun)
		info.TxOverrun = int64PtrFromUint(stats.TxOverrun)
	}
	info.RxBps = copyFloatPtr(rate.RxBytesPerSecond)
	info.TxBps = copyFloatPtr(rate.TxBytesPerSecond)
}

func interfaceAddressFrom(address hostfacts.InterfaceAddress) InterfaceAddress {
	out := InterfaceAddress{
		Family:                   normalizeAddressFamily(address.Family),
		CIDR:                     address.CIDR,
		Local:                    address.Local,
		PrefixLen:                copyIntPtr(address.PrefixLen),
		Scope:                    address.Scope,
		Label:                    address.Label,
		Dynamic:                  address.Dynamic,
		Deprecated:               address.Deprecated,
		Tentative:                address.Tentative,
		DadFailed:                address.DadFailed,
		ValidLifeTimeSeconds:     copyUint64Ptr(address.ValidLifeTimeSeconds),
		PreferredLifeTimeSeconds: copyUint64Ptr(address.PreferredLifeTimeSeconds),
	}
	if address.Peer != "" {
		peer := address.Peer
		out.Peer = &peer
	}
	if out.CIDR == "" && address.Local != "" {
		if address.PrefixLen != nil {
			out.CIDR = fmt.Sprintf("%s/%d", address.Local, *address.PrefixLen)
		} else {
			out.CIDR = address.Local
		}
	}
	return out
}

func normalizeAddressFamily(family string) string {
	switch strings.ToLower(strings.TrimSpace(family)) {
	case "ipv4", "inet", "4":
		return "ipv4"
	case "ipv6", "inet6", "6":
		return "ipv6"
	}
	return strings.ToLower(strings.TrimSpace(family))
}

// runtimeInterfaceType derives a readable type for a runtime-only interface.
func runtimeInterfaceType(runtime *hostfacts.Interface) string {
	if runtime == nil {
		return "unknown"
	}
	if kind := strings.TrimSpace(runtime.Kind); kind != "" {
		return kind
	}
	switch strings.ToLower(strings.TrimSpace(runtime.LinkType)) {
	case "ether":
		return "ethernet"
	case "loopback":
		return "loopback"
	case "ppp":
		return "pppoe"
	case "none":
		return "unknown"
	case "":
		return "unknown"
	}
	return strings.ToLower(strings.TrimSpace(runtime.LinkType))
}

// deriveOperStatus maps hostfacts' best-effort link state onto the legacy
// up/down/unknown vocabulary. It never reports "up" without evidence.
func deriveOperStatus(runtime *hostfacts.Interface) string {
	if runtime == nil {
		return "unknown"
	}
	if runtime.Up != nil {
		if *runtime.Up {
			return "up"
		}
		return "down"
	}
	switch strings.ToLower(strings.TrimSpace(runtime.OperState)) {
	case "up":
		return "up"
	case "down", "lowerlayerdown", "notpresent", "dormant":
		return "down"
	}
	if !runtime.AdminUp {
		return "down"
	}
	return "unknown"
}

// ---------------------------------------------------------------------------
// Kernel routes
// ---------------------------------------------------------------------------

func kernelRoutesFromFacts(snap hostfacts.Snapshot, haveFacts bool) ([]KernelRoute, bool, []string) {
	routes := []KernelRoute{}
	errs := []string{}
	if !haveFacts {
		return routes, false, errs
	}
	if len(snap.Routes.Errors) > 0 {
		errs = append(errs, snap.Routes.Errors...)
	}
	if !snap.Routes.Available {
		return routes, false, errs
	}
	for _, route := range snap.Routes.Items {
		routes = append(routes, kernelRouteFrom(route))
	}
	return routes, true, errs
}

func kernelRouteFrom(route hostfacts.Route) KernelRoute {
	out := KernelRoute{
		Family:         normalizeAddressFamily(route.Family),
		Table:          route.Table,
		Destination:    route.Destination,
		Default:        route.Default,
		Type:           route.Type,
		Protocol:       route.Protocol,
		Origin:         string(route.Origin),
		Scope:          route.Scope,
		Dev:            route.Dev,
		Via:            route.Via,
		PrefSrc:        route.PrefSrc,
		Metric:         copyIntPtr(route.Metric),
		Pref:           route.Pref,
		ExpiresSeconds: copyInt64Ptr(route.ExpiresSeconds),
		MTU:            copyIntPtr(route.MTU),
		Flags:          append([]string{}, route.Flags...),
		Nexthops:       []KernelRouteNexthop{},
	}
	if out.Table == "" {
		out.Table = "main"
	}
	if out.Type == "" {
		out.Type = "unicast"
	}
	if out.Origin == "" {
		out.Origin = string(hostfacts.RouteOriginOther)
	}
	if !out.Default {
		destination := strings.ToLower(strings.TrimSpace(route.Destination))
		out.Default = destination == "default" || destination == "0.0.0.0/0" || destination == "::/0"
	}
	if out.Flags == nil {
		out.Flags = []string{}
	}
	for _, hop := range route.Nexthops {
		out.Nexthops = append(out.Nexthops, KernelRouteNexthop{
			Via: hop.Via, Dev: hop.Dev, Weight: hop.Weight, Flags: append([]string{}, hop.Flags...),
		})
	}
	return out
}

// ---------------------------------------------------------------------------
// Host health
// ---------------------------------------------------------------------------

func healthFromFacts(snap hostfacts.Snapshot, haveFacts bool) HealthData {
	health := HealthData{
		HealthData:   changes.HealthData{CPU: nil, Memory: nil, Disk: nil, Temperature: nil, Load: nil},
		Disks:        []DiskUsage{},
		Temperatures: []TemperatureReading{},
		Errors:       []string{},
	}
	if !haveFacts {
		return health
	}
	facts := snap.Health
	health.Errors = append(health.Errors, facts.Errors...)
	if health.Errors == nil {
		health.Errors = []string{}
	}
	health.CPU = copyFloatPtr(facts.CPU)
	if facts.CPUCores > 0 {
		cores := facts.CPUCores
		health.CPUCores = &cores
	}
	if facts.Load != nil && facts.Load.Load1 != nil && facts.Load.Load5 != nil && facts.Load.Load15 != nil {
		health.Load = []float64{*facts.Load.Load1, *facts.Load.Load5, *facts.Load.Load15}
	}
	if memory := facts.Memory; memory != nil {
		health.MemoryTotalBytes = int64PtrFromUintPtr(memory.TotalBytes)
		health.MemoryUsedBytes = int64PtrFromUintPtr(memory.UsedBytes)
		health.MemoryAvailableBytes = int64PtrFromUintPtr(memory.AvailableBytes)
		health.SwapTotalBytes = int64PtrFromUintPtr(memory.SwapTotalBytes)
		health.SwapUsedBytes = int64PtrFromUintPtr(memory.SwapUsedBytes)
		if health.MemoryTotalBytes != nil && health.MemoryUsedBytes != nil && *health.MemoryTotalBytes > 0 {
			percent := float64(*health.MemoryUsedBytes) / float64(*health.MemoryTotalBytes) * 100
			health.Memory = &percent
		}
		if health.SwapTotalBytes != nil && health.SwapUsedBytes != nil && *health.SwapTotalBytes > 0 {
			percent := float64(*health.SwapUsedBytes) / float64(*health.SwapTotalBytes) * 100
			health.SwapPercent = &percent
		}
	}
	if facts.Disks.Root != nil {
		root := diskUsageFrom(*facts.Disks.Root)
		health.Disks = append(health.Disks, root)
		if root.UsedPercent != nil {
			percent := *root.UsedPercent
			health.Disk = &percent
		}
	}
	if facts.Disks.Config != nil {
		health.Disks = append(health.Disks, diskUsageFrom(*facts.Disks.Config))
	}
	for _, reading := range facts.Temperatures {
		health.Temperatures = append(health.Temperatures, TemperatureReading{
			Source: reading.Source, Kind: reading.Kind, Label: reading.Label, Chip: reading.Chip, Celsius: reading.Celsius,
		})
	}
	if facts.MaxTemperatureCelsius != nil {
		maxTemp := *facts.MaxTemperatureCelsius
		health.Temperature = &maxTemp
	}
	if facts.EDAC != nil {
		edac := &EdacHealth{
			Controllers:         []EDACController{},
			CorrectableErrors:   int64PtrFromUintPtr(facts.EDAC.CorrectableErrors),
			UncorrectableErrors: int64PtrFromUintPtr(facts.EDAC.UncorrectableErrors),
		}
		for _, controller := range facts.EDAC.Controllers {
			edac.Controllers = append(edac.Controllers, EDACController{
				Name:                controller.Name,
				CorrectableErrors:   int64PtrFromUintPtr(controller.CorrectableErrors),
				UncorrectableErrors: int64PtrFromUintPtr(controller.UncorrectableErrors),
			})
		}
		health.EDAC = edac
	}
	if !snap.CollectedAt.IsZero() {
		collected := snap.CollectedAt.UnixMilli()
		health.CollectedAt = &collected
	}
	return health
}

func diskUsageFrom(disk hostfacts.DiskUsage) DiskUsage {
	return DiskUsage{
		Path:           disk.Path,
		TotalBytes:     int64PtrFromUintPtr(disk.TotalBytes),
		UsedBytes:      int64PtrFromUintPtr(disk.UsedBytes),
		AvailableBytes: int64PtrFromUintPtr(disk.AvailableBytes),
		UsedPercent:    copyFloatPtr(disk.UsedPercent),
	}
}

func uptimeFromFacts(snap hostfacts.Snapshot, haveFacts bool) *int64 {
	if !haveFacts || snap.Health.UptimeSeconds == nil || *snap.Health.UptimeSeconds < 0 {
		return nil
	}
	uptime := int64(*snap.Health.UptimeSeconds)
	return &uptime
}

// ---------------------------------------------------------------------------
// DHCP leases
// ---------------------------------------------------------------------------

type leaseObservation struct {
	available   bool
	active      []hostfacts.Lease
	expired     int
	declined    int
	collectedAt *int64
}

// observeLeases keeps only currently active leases (Kea state active and not
// past expiry). Declined/expired/reclaimed rows are counted, never listed as
// active. Without a readable Kea source every count stays nil/unknown.
func observeLeases(snap hostfacts.Snapshot, haveFacts bool) leaseObservation {
	obs := leaseObservation{active: []hostfacts.Lease{}}
	if !haveFacts || !snap.Leases.Available {
		return obs
	}
	obs.available = true
	if !snap.CollectedAt.IsZero() {
		collected := snap.CollectedAt.UnixMilli()
		obs.collectedAt = &collected
	}
	for _, lease := range snap.Leases.Items {
		switch lease.State {
		case hostfacts.LeaseStateActive:
			if lease.RemainingSeconds != nil && *lease.RemainingSeconds < 0 {
				obs.expired++
				continue
			}
			obs.active = append(obs.active, lease)
		case hostfacts.LeaseStateDeclined:
			obs.declined++
		case hostfacts.LeaseStateExpired:
			obs.expired++
		}
	}
	return obs
}

// leaseSummary derives count/capacity/utilization. Utilization is nil unless
// the active count and a non-zero configured capacity are both known.
func leaseSummary(obs leaseObservation, pools []changes.DhcpPool) *DhcpLeaseSummary {
	summary := &DhcpLeaseSummary{
		Source:      "none",
		Available:   obs.available,
		Capacity:    poolCapacity(pools),
		CollectedAt: obs.collectedAt,
	}
	if !obs.available {
		return summary
	}
	summary.Source = "kea"
	active := len(obs.active)
	expired := obs.expired
	declined := obs.declined
	summary.Active = &active
	summary.Expired = &expired
	summary.Declined = &declined
	if summary.Capacity != nil && *summary.Capacity > 0 {
		utilization := float64(active) / float64(*summary.Capacity) * 100
		summary.UtilizationPercent = &utilization
	}
	return summary
}

// poolCapacity sums the number of addresses in every configured dynamic pool
// range. nil means no range could be understood (unknown, not zero).
func poolCapacity(pools []changes.DhcpPool) *int {
	total := 0
	known := false
	for _, pool := range pools {
		start, errStart := netip.ParseAddr(strings.TrimSpace(pool.RangeStart))
		stop, errStop := netip.ParseAddr(strings.TrimSpace(pool.RangeEnd))
		if errStart != nil || errStop != nil || start.Is4() != stop.Is4() || start.Compare(stop) > 0 {
			continue
		}
		size, ok := addressRangeSize(start, stop)
		if !ok {
			return nil
		}
		if total > math.MaxInt-size {
			return nil
		}
		total += size
		known = true
	}
	if !known {
		return nil
	}
	return &total
}

func addressRangeSize(start, stop netip.Addr) (int, bool) {
	startBytes := start.As16()
	stopBytes := stop.As16()
	first := new(big.Int).SetBytes(startBytes[:])
	last := new(big.Int).SetBytes(stopBytes[:])
	count := new(big.Int).Sub(last, first)
	count.Add(count, big.NewInt(1))
	if !count.IsInt64() {
		return 0, false
	}
	n := count.Int64()
	if n <= 0 || n > int64(math.MaxInt) {
		return 0, false
	}
	return int(n), true
}

func dhcpLeasesFromFacts(active []hostfacts.Lease, pools []changes.DhcpPool, reservations []changes.DhcpReservation) []changes.DhcpLease {
	out := make([]changes.DhcpLease, 0, len(active))
	reserved := make(map[string]bool, len(reservations))
	for _, reservation := range reservations {
		if key := canonicalIPKey(reservation.IP); key != "" {
			reserved[key] = true
		}
	}
	for _, lease := range active {
		ip := canonicalIPKey(lease.Address)
		if ip == "" {
			ip = lease.Address
		}
		out = append(out, changes.DhcpLease{
			ID:        lease.Address,
			Hostname:  cleanLeaseHostname(lease.Hostname),
			IP:        ip,
			Mac:       leaseMacText(lease.HWAddr),
			PoolID:    poolIDForAddress(lease.Address, pools),
			Status:    "active",
			ExpiresAt: copyInt64Ptr(lease.ExpiresAt),
			IsStatic:  reserved[ip],
		})
	}
	return out
}

func cleanLeaseHostname(raw string) string {
	hostname := strings.TrimSpace(raw)
	if hostname == "*" || hostname == "-" {
		return ""
	}
	return hostname
}

func leaseMacText(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if mac, err := net.ParseMAC(raw); err == nil {
		return strings.ToUpper(mac.String())
	}
	return raw
}

func poolIDForAddress(address string, pools []changes.DhcpPool) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil {
		return ""
	}
	for _, pool := range pools {
		prefix, perr := netip.ParsePrefix(strings.TrimSpace(pool.Subnet))
		if perr != nil {
			continue
		}
		if prefix.Contains(ip) {
			return pool.ID
		}
	}
	return ""
}

func canonicalIPKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if ip, err := netip.ParseAddr(raw); err == nil {
		return ip.Unmap().String()
	}
	return raw
}

// ---------------------------------------------------------------------------
// Clients / endpoints
// ---------------------------------------------------------------------------

type endpointBuilder struct {
	key          string
	mac          string
	ips          []string
	ipSeen       map[string]bool
	hostname     string
	sources      []string
	sourceSeen   map[string]bool
	leaseSeen    int64
	leaseSeenSrc string
	neighborSeen bool
	neighborAt   int64
	dev          string
}

func newEndpointBuilder(key string) *endpointBuilder {
	return &endpointBuilder{key: key, ipSeen: map[string]bool{}, sourceSeen: map[string]bool{}}
}

func (b *endpointBuilder) addIP(ip string) {
	canonical := canonicalIPKey(ip)
	if canonical == "" || b.ipSeen[canonical] {
		return
	}
	b.ipSeen[canonical] = true
	b.ips = append(b.ips, canonical)
}

func (b *endpointBuilder) addSource(source string) {
	if source == "" || b.sourceSeen[source] {
		return
	}
	b.sourceSeen[source] = true
	b.sources = append(b.sources, source)
}

// mergeEndpoints builds the online endpoint list from active Kea leases and
// usable ARP/NDP neighbours. Devices are merged by MAC (or IP when a lease has
// no MAC); no offline history, vendor, traffic or first-seen data is invented.
func mergeEndpoints(obs leaseObservation, snap hostfacts.Snapshot, haveFacts bool) []ClientDevice {
	collectedMs := int64(0)
	if haveFacts && !snap.CollectedAt.IsZero() {
		collectedMs = snap.CollectedAt.UnixMilli()
	}
	builders := map[string]*endpointBuilder{}
	order := []string{}
	get := func(key string) *endpointBuilder {
		if existing, ok := builders[key]; ok {
			return existing
		}
		created := newEndpointBuilder(key)
		builders[key] = created
		order = append(order, key)
		return created
	}
	for _, lease := range obs.active {
		mac := normalizeMACLower(lease.HWAddr)
		key := "mac:" + mac
		if mac == "" {
			ip := canonicalIPKey(lease.Address)
			if ip == "" {
				continue
			}
			key = "ip:" + ip
		}
		builder := get(key)
		if builder.mac == "" {
			builder.mac = mac
		}
		builder.addIP(lease.Address)
		builder.addSource("lease")
		if hostname := cleanLeaseHostname(lease.Hostname); hostname != "" && builder.hostname == "" {
			builder.hostname = hostname
		}
		seenAt, seenSource := int64(0), ""
		if lease.Cltt != nil {
			seenAt, seenSource = *lease.Cltt*1000, "lease-cltt"
		} else if collectedMs > 0 {
			seenAt, seenSource = collectedMs, "collected"
		}
		if seenAt > builder.leaseSeen {
			builder.leaseSeen = seenAt
			builder.leaseSeenSrc = seenSource
		}
	}
	if haveFacts && snap.Neighbors.Available {
		for _, neighbor := range snap.Neighbors.Items {
			mac := normalizeMACLower(neighbor.MAC)
			if mac == "" || !neighborUsable(neighbor) {
				continue
			}
			ip := canonicalIPKey(neighbor.IP)
			if ip == "" {
				continue
			}
			builder := get("mac:" + mac)
			builder.mac = mac
			builder.addIP(ip)
			builder.addSource("neighbor")
			builder.neighborSeen = true
			if collectedMs > builder.neighborAt {
				builder.neighborAt = collectedMs
			}
			if builder.dev == "" && neighbor.Dev != "" {
				builder.dev = neighbor.Dev
			}
		}
	}
	out := make([]ClientDevice, 0, len(order))
	for _, key := range order {
		builder := builders[key]
		sortEndpointIPs(builder.ips)
		if len(builder.ips) == 0 {
			continue
		}
		primary := builder.ips[0]
		lastSeen, lastSeenSource := int64(0), ""
		if builder.neighborSeen {
			lastSeen, lastSeenSource = builder.neighborAt, "neighbor"
		}
		if builder.leaseSeen > lastSeen {
			lastSeen, lastSeenSource = builder.leaseSeen, builder.leaseSeenSrc
		}
		if lastSeen == 0 {
			lastSeen = collectedMs
			if lastSeenSource == "" {
				lastSeenSource = "collected"
			}
		}
		device := ClientDevice{
			ClientDevice: changes.ClientDevice{
				ID: builder.key, Name: primary, IP: primary, Mac: builder.mac,
				DeviceType: "other", Connection: "wired", Online: true,
				FirstSeen: 0, LastSeen: lastSeen, UploadBytes: 0, DownloadBytes: 0,
			},
			IPs:            append([]string{}, builder.ips...),
			Sources:        append([]string{}, builder.sources...),
			LastSeenSource: lastSeenSource,
		}
		if builder.hostname != "" {
			hostname := builder.hostname
			device.Hostname = &hostname
			device.ClientDevice.Hostname = hostname
			device.Name = hostname
		}
		if builder.dev != "" {
			dev := builder.dev
			device.Interface = &dev
		}
		if device.IPs == nil {
			device.IPs = []string{}
		}
		if device.Sources == nil {
			device.Sources = []string{}
		}
		out = append(out, device)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, aerr := netip.ParseAddr(out[i].IP)
		b, berr := netip.ParseAddr(out[j].IP)
		if aerr == nil && berr == nil {
			if a.Is4() != b.Is4() {
				return a.Is4()
			}
			if cmp := a.Compare(b); cmp != 0 {
				return cmp < 0
			}
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func neighborUsable(neighbor hostfacts.Neighbor) bool {
	switch strings.ToUpper(strings.TrimSpace(neighbor.State)) {
	case "FAILED", "INCOMPLETE":
		return false
	}
	return neighbor.MAC != ""
}

func normalizeMACLower(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	mac, err := net.ParseMAC(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(mac.String())
}

func sortEndpointIPs(ips []string) {
	sort.SliceStable(ips, func(i, j int) bool {
		a, aerr := netip.ParseAddr(ips[i])
		b, berr := netip.ParseAddr(ips[j])
		if aerr == nil && berr == nil {
			if a.Is4() != b.Is4() {
				return a.Is4()
			}
			return a.Compare(b) < 0
		}
		return ips[i] < ips[j]
	})
}

// quarantinedClientIDs returns the client ids of enabled rules that carry the
// V1 managed client tag prefix [VP:client:<id>]. Untagged or arbitrary rules
// are never reported as quarantined.
func quarantinedClientIDs(chains changes.FirewallSet) []string {
	ids := []string{}
	seen := map[string]bool{}
	for _, chain := range changes.ChainNames {
		state := chains[chain]
		if state == nil {
			continue
		}
		ruleSets := [][]changes.FirewallRule{state.Rules}
		if state.IPv6 != nil {
			ruleSets = append(ruleSets, state.IPv6.Rules)
		}
		for _, rules := range ruleSets {
			for _, rule := range rules {
				if !rule.Enabled || derefStr(rule.ManagedBy) != "client" {
					continue
				}
				clientID := derefStr(rule.ClientID)
				if clientID == "" || seen[clientID] {
					continue
				}
				seen[clientID] = true
				ids = append(ids, clientID)
			}
		}
	}
	return ids
}

// ---------------------------------------------------------------------------
// DNS upstream probing
// ---------------------------------------------------------------------------

// systemDNSProbe builds a resolver that sends the query directly to server:53
// (the configured upstream), with the caller's context deadline as the only
// bound. It resolves a single fixed probe name (example.com by default).
func systemDNSProbe(host string) DNSProbeFunc {
	return func(ctx context.Context, server string) error {
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				dialer := net.Dialer{}
				return dialer.DialContext(dialCtx, network, net.JoinHostPort(server, "53"))
			},
		}
		addrs, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return err
		}
		if len(addrs) == 0 {
			return fmt.Errorf("no addresses returned for %s", host)
		}
		return nil
	}
}

func classifyDNSUpstream(address string) (protocol string, probeable bool) {
	trimmed := strings.TrimSpace(address)
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "https://"):
		return "DoH", false
	case strings.HasPrefix(lower, "tls://"), strings.HasPrefix(lower, "dot://"):
		return "DoT", false
	}
	host := trimmed
	if splitHost, _, err := net.SplitHostPort(trimmed); err == nil {
		host = splitHost
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if ip := net.ParseIP(host); ip != nil {
		return "UDP", true
	}
	return "UDP", false
}

// enrichDNSUpstreams turns configured forwarders into probe-enriched entries.
// Results (successes and failures) are cached for DNSProbeTTL so a page refresh
// never waits on unbounded or repeated resolution. Probes run concurrently with
// a fixed per-probe timeout and bounded concurrency.
func (o *observability) enrichDNSUpstreams(ctx context.Context, upstreams []changes.DnsUpstream) []DnsUpstream {
	results := make([]DnsUpstream, 0, len(upstreams))
	if len(upstreams) == 0 {
		return results
	}
	if o == nil {
		for _, upstream := range upstreams {
			protocol, _ := classifyDNSUpstream(upstream.Address)
			results = append(results, DnsUpstream{DnsUpstream: changes.DnsUpstream{Address: upstream.Address, Protocol: protocol, Status: "unknown"}, Probe: "none"})
		}
		return results
	}
	o.dnsMu.Lock()
	defer o.dnsMu.Unlock()
	now := o.now()
	type probeJob struct {
		index   int
		address string
	}
	jobs := []probeJob{}
	for _, upstream := range upstreams {
		protocol, probeable := classifyDNSUpstream(upstream.Address)
		entry := DnsUpstream{
			DnsUpstream: changes.DnsUpstream{
				Address: upstream.Address, Protocol: protocol, LatencyMs: nil, Status: "unknown", Queries24h: nil,
			},
			Probe: "none",
		}
		if !probeable {
			detail := "仅对纯 IPv4/IPv6 上游执行主动解析探测；DoH/DoT 或主机名上游未探测"
			entry.Detail = &detail
			results = append(results, entry)
			continue
		}
		if cached, ok := o.dnsCache[upstream.Address]; ok {
			elapsed := now.Sub(cached.checkedAt)
			if elapsed >= 0 && elapsed < o.dnsProbeTTL {
				entry.Probe = "dns"
				applyDNSProbeResult(&entry, cached)
				results = append(results, entry)
				continue
			}
		}
		if ctx.Err() != nil {
			detail := "请求已取消，未执行 DNS 探测"
			entry.Probe = "dns"
			entry.Detail = &detail
			results = append(results, entry)
			continue
		}
		results = append(results, entry)
		jobs = append(jobs, probeJob{index: len(results) - 1, address: upstream.Address})
	}
	if len(jobs) == 0 {
		return results
	}
	type probeOutcome struct {
		job     probeJob
		err     error
		latency time.Duration
	}
	// The whole probe round is bounded by a fixed short budget so a large or
	// misbehaving upstream list can never stall a page request.
	const maxDNSProbeSession = 5 * time.Second
	sessionCtx, sessionCancel := context.WithTimeout(ctx, maxDNSProbeSession)
	defer sessionCancel()
	outcomes := make(chan probeOutcome, len(jobs))
	sem := make(chan struct{}, maxDNSProbeConcurrency)
	var wg sync.WaitGroup
	for _, job := range jobs {
		wg.Add(1)
		go func(job probeJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			started := time.Now()
			probeCtx, cancel := context.WithTimeout(sessionCtx, o.dnsProbeTimeout)
			err := o.dnsProbe(probeCtx, job.address)
			cancel()
			outcomes <- probeOutcome{job: job, err: err, latency: time.Since(started)}
		}(job)
	}
	wg.Wait()
	close(outcomes)
	for outcome := range outcomes {
		result := dnsProbeResultFrom(outcome.err, outcome.latency, now)
		o.dnsCache[outcome.job.address] = result
		applyDNSProbeResult(&results[outcome.job.index], result)
	}
	return results
}

func dnsProbeResultFrom(err error, latency time.Duration, checkedAt time.Time) dnsProbeResult {
	result := dnsProbeResult{checkedAt: checkedAt}
	if err != nil {
		detail := "DNS 探测失败"
		if errors.Is(err, context.DeadlineExceeded) {
			detail = "DNS 探测超时"
		} else if text := strings.TrimSpace(err.Error()); text != "" {
			detail = "DNS 探测失败：" + truncateRunes(text, dnsProbeDetailMax)
		}
		result.status = "down"
		result.detail = &detail
		return result
	}
	result.status = "healthy"
	ms := latency.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	result.latencyMs = &ms
	return result
}

func applyDNSProbeResult(entry *DnsUpstream, result dnsProbeResult) {
	entry.Probe = "dns"
	entry.Status = result.status
	entry.LatencyMs = copyInt64Ptr(result.latencyMs)
	entry.Detail = copyStringPtr(result.detail)
	if !result.checkedAt.IsZero() {
		checked := result.checkedAt.UnixMilli()
		entry.LastCheckedAt = &checked
	}
}

// dnsServiceStatus summarizes probe results for /api/system. It never claims
// "running" without a successful probe and never claims a fake failure.
func dnsServiceStatus(upstreams []DnsUpstream, configured int) (string, string) {
	if configured == 0 {
		return "unknown", "运行配置中未发现 DNS 上游"
	}
	healthy, down, unknown := 0, 0, 0
	for _, upstream := range upstreams {
		switch upstream.Status {
		case "healthy":
			healthy++
		case "down":
			down++
		default:
			unknown++
		}
	}
	switch {
	case healthy > 0 && down == 0 && unknown == 0:
		return "running", fmt.Sprintf("%d 个上游解析探测正常", healthy)
	case healthy > 0 && down == 0:
		return "running", fmt.Sprintf("%d 个上游解析探测正常 · %d 个未探测（DoH/DoT 等）", healthy, unknown)
	case healthy > 0:
		return "degraded", fmt.Sprintf("%d 个正常 · %d 个失败 · %d 个未探测", healthy, down, unknown)
	case down > 0:
		return "degraded", fmt.Sprintf("%d 个上游探测失败 · %d 个未探测", down, unknown)
	default:
		return "unknown", fmt.Sprintf("%d 个上游未做主动探测", unknown)
	}
}

// dhcpServiceStatus combines systemd observations of the Kea units with the
// configuration/lease availability. It reports "unknown" unless systemd was
// actually observed; configuration presence is never treated as running.
func dhcpServiceStatus(services []hostfacts.ServiceFact, servicesAvailable bool, poolCount int, leaseAvailable bool) (string, string) {
	if servicesAvailable {
		parts := []string{}
		running, stopped, degraded, observed := 0, 0, 0, 0
		for _, unit := range []string{"kea-dhcp4-server.service", "kea-dhcp6-server.service"} {
			fact, ok := serviceFactByUnit(services, unit)
			if !ok {
				parts = append(parts, unit+"=unknown")
				continue
			}
			parts = append(parts, unit+"="+fact.Status)
			switch fact.Status {
			case hostfacts.ServiceRunning:
				running++
				observed++
			case hostfacts.ServiceStopped, hostfacts.ServiceAbsent:
				if fact.Status == hostfacts.ServiceStopped {
					observed++
				}
				stopped++
			case hostfacts.ServiceFailed, hostfacts.ServiceStarting, hostfacts.ServiceStopping:
				degraded++
				observed++
			}
		}
		detail := "systemd: " + strings.Join(parts, " · ")
		switch {
		case running > 0:
			return "running", detail
		case degraded > 0:
			return "degraded", detail
		case stopped > 0 && observed > 0:
			return "stopped", detail
		}
		if leaseAvailable {
			return "unknown", detail + "（检测到 Kea 租约文件，服务单元状态未确认）"
		}
		return "unknown", detail
	}
	if poolCount > 0 {
		return "unknown", fmt.Sprintf("配置中有 %d 个地址池；Kea 服务状态未知", poolCount)
	}
	if leaseAvailable {
		return "unknown", "检测到 Kea 租约数据；Kea 服务状态未知"
	}
	return "unknown", "运行配置中未发现 DHCP 地址池"
}

func serviceFactByUnit(services []hostfacts.ServiceFact, unit string) (hostfacts.ServiceFact, bool) {
	for _, fact := range services {
		if fact.Unit == unit {
			return fact, true
		}
	}
	return hostfacts.ServiceFact{}, false
}

func servicesFromFacts(snap hostfacts.Snapshot, haveFacts bool) ([]hostfacts.ServiceFact, bool) {
	if !haveFacts || !snap.Health.Services.Available {
		return nil, false
	}
	return snap.Health.Services.Items, true
}

// sshServiceStatus reports the observed ssh.service state, or unknown when
// systemd was not readable.
func sshServiceStatus(snap hostfacts.Snapshot, haveFacts bool) (string, string) {
	items, available := servicesFromFacts(snap, haveFacts)
	if !available {
		return "unknown", "systemd 状态未知"
	}
	// VyOS normally runs sshd as ssh@default.service while the plain template is
	// inactive. Prefer an observed active instance; otherwise report the first
	// observed unit (or unknown when neither was returned).
	fallback := ""
	for _, unit := range []string{"ssh@default.service", "ssh.service"} {
		fact, ok := serviceFactByUnit(items, unit)
		if !ok {
			continue
		}
		status, detail := systemdServiceStatus(fact)
		if status == "running" || status == "degraded" {
			return status, detail
		}
		if fallback == "" {
			fallback = detail
		}
	}
	if fallback != "" {
		return "stopped", fallback
	}
	return "unknown", "systemd 未返回 ssh.service 或 ssh@default.service 状态"
}

func dhcpServiceStatusFromFacts(snap hostfacts.Snapshot, haveFacts bool, poolCount int, leaseAvailable bool) (string, string) {
	items, available := servicesFromFacts(snap, haveFacts)
	return dhcpServiceStatus(items, available, poolCount, leaseAvailable)
}

// systemdServiceStatus maps one observed systemd unit state onto the API's
// running/stopped/degraded/unknown vocabulary.
func systemdServiceStatus(fact hostfacts.ServiceFact) (string, string) {
	detail := fmt.Sprintf("systemd: %s %s", fact.Unit, fact.Status)
	if fact.ActiveState != "" {
		detail = fmt.Sprintf("systemd: %s active=%s/%s", fact.Unit, fact.ActiveState, fact.SubState)
	}
	switch fact.Status {
	case hostfacts.ServiceRunning:
		return "running", detail
	case hostfacts.ServiceStarting, hostfacts.ServiceStopping, hostfacts.ServiceFailed:
		return "degraded", detail
	case hostfacts.ServiceStopped:
		return "stopped", detail
	case hostfacts.ServiceAbsent:
		return "unknown", detail + "（单元不存在）"
	}
	return "unknown", detail
}

// ---------------------------------------------------------------------------
// Small pointer/convert helpers (no aliasing into the snapshot)
// ---------------------------------------------------------------------------

func copyBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyUint64Ptr(p *uint64) *uint64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyFloatPtr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func int64PtrFromUint(v uint64) *int64 {
	if v > math.MaxInt64 {
		return nil
	}
	n := int64(v)
	return &n
}

func int64PtrFromUintPtr(p *uint64) *int64 {
	if p == nil {
		return nil
	}
	return int64PtrFromUint(*p)
}

func floatPtrFromUint(v uint64) *float64 {
	f := float64(v)
	return &f
}
