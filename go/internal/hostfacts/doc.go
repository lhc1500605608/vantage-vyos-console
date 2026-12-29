// Package hostfacts collects read-only facts about the local Linux host that
// runs the Vantage API: live interface state and counters, the kernel routing
// table, host health, Kea DHCP leases and ARP/neighbour entries.
//
// The package never writes to the host and never invokes a shell. External
// commands are limited to fixed absolute candidate paths and fixed argv
// (iproute2 `ip`, and `systemctl show` for a small, validated unit list);
// everything else is read from procfs/sysfs. Output, file and entry sizes are
// bounded so a misbehaving host cannot stall the API or exhaust memory.
//
// All data sources are injectable (Runner, FS, StatFS, Now) so the package
// compiles and is fully testable on Windows without running host commands.
// Absent data is always reported as nil/unknown or as an explicit error in the
// section status; zero is only reported when the kernel actually reported zero.
package hostfacts
