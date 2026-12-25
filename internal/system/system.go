// Package system reads the network state that the operating system already knows. It sends no packets.
package system

import (
	"net"
	"net/netip"
	"slices"
	"time"
)

// Interface is one network adapter. Counters are nil when the system does not report them.
type Interface struct {
	Index     int            `json:"index"`
	Name      string         `json:"name"`
	Up        bool           `json:"up"`
	Loopback  bool           `json:"loopback"`
	MTU       int            `json:"mtu"`
	Hardware  string         `json:"hardware_address,omitempty"`
	Addresses []netip.Prefix `json:"addresses,omitempty"`
	Counters  *Counters      `json:"counters,omitempty"`
}

// Counters are totals since the adapter started.
type Counters struct {
	BytesIn    uint64 `json:"bytes_in"`
	BytesOut   uint64 `json:"bytes_out"`
	PacketsIn  uint64 `json:"packets_in"`
	PacketsOut uint64 `json:"packets_out"`
	Errors     uint64 `json:"errors"`
	Dropped    uint64 `json:"dropped"`
}

// Gateway is a default route.
type Gateway struct {
	Interface int        `json:"interface"`
	Address   netip.Addr `json:"address"`
}

// Connection is a TCP socket of this computer.
type Connection struct {
	State  string         `json:"state"`
	Local  netip.AddrPort `json:"local"`
	Remote netip.AddrPort `json:"remote"`
}

// Snapshot is the network state at one moment. Missing lists what this system could not provide.
type Snapshot struct {
	Time        time.Time    `json:"time"`
	Interfaces  []Interface  `json:"interfaces"`
	Gateways    []Gateway    `json:"gateways"`
	DNSServers  []netip.Addr `json:"dns_servers"`
	Connections []Connection `json:"connections"`
	Missing     []string     `json:"missing,omitempty"`
}

// Read collects a snapshot.
func Read() (Snapshot, error) {
	snapshot := Snapshot{Time: time.Now()}
	list, err := net.Interfaces()
	if err != nil {
		return snapshot, err
	}
	counters, err := readCounters(list)
	snapshot.note("interface counters", err)
	config, err := readConfig()
	snapshot.Gateways, snapshot.DNSServers = config.gateways, config.servers
	snapshot.note("gateways and DNS servers", err)
	for _, item := range list {
		entry := Interface{
			Index: item.Index, Name: item.Name, MTU: item.MTU, Hardware: item.HardwareAddr.String(),
			Up: item.Flags&net.FlagUp != 0, Loopback: item.Flags&net.FlagLoopback != 0,
		}
		if value, ok := counters[item.Index]; ok {
			entry.Counters = &value
		}
		if entry.Addresses = config.addresses[item.Index]; config.addresses == nil {
			addresses, _ := item.Addrs() // An adapter that has just disappeared simply has no addresses.
			for _, address := range addresses {
				if prefix, err := netip.ParsePrefix(address.String()); err == nil {
					entry.Addresses = append(entry.Addresses, prefix)
				}
			}
		}
		snapshot.Interfaces = append(snapshot.Interfaces, entry)
	}
	snapshot.Connections, err = readConnections()
	snapshot.note("connections", err)
	return snapshot, nil
}

// config is what the system knows beyond the interface list.
type config struct {
	gateways []Gateway
	servers  []netip.Addr
	// addresses is nil where the interface list itself is the best source. On Windows, asking it for the addresses of one
	// adapter reads those of all adapters.
	addresses map[int][]netip.Prefix
}

func (s *Snapshot) note(what string, err error) {
	if err != nil {
		s.Missing = append(s.Missing, what+": "+err.Error())
	}
}

// Active returns the adapters that are up, have an address beyond the link itself, and are not the loopback.
func (s Snapshot) Active() []Interface {
	return slices.DeleteFunc(slices.Clone(s.Interfaces), func(i Interface) bool {
		usable := slices.ContainsFunc(i.Addresses, func(p netip.Prefix) bool { return !p.Addr().IsLinkLocalUnicast() })
		return !i.Up || i.Loopback || !usable
	})
}

// States counts connections by TCP state.
func (s Snapshot) States() map[string]int {
	states := map[string]int{}
	for _, connection := range s.Connections {
		states[connection.State]++
	}
	return states
}

// Rate is the traffic of one adapter between two snapshots, in bytes per second.
type Rate struct{ In, Out float64 }

// Rates compares two snapshots. Adapters whose counters were reset in between are left out.
func Rates(before, after Snapshot) map[int]Rate {
	seconds := after.Time.Sub(before.Time).Seconds()
	rates := map[int]Rate{}
	if seconds <= 0 {
		return rates
	}
	old := map[int]*Counters{}
	for _, item := range before.Interfaces {
		old[item.Index] = item.Counters
	}
	for _, item := range after.Interfaces {
		was, now := old[item.Index], item.Counters
		if was == nil || now == nil || now.BytesIn < was.BytesIn || now.BytesOut < was.BytesOut {
			continue
		}
		rates[item.Index] = Rate{In: float64(now.BytesIn-was.BytesIn) / seconds, Out: float64(now.BytesOut-was.BytesOut) / seconds}
	}
	return rates
}

// Kind describes an address without revealing it.
func Kind(address netip.Addr) string {
	family := "IPv6"
	if address.Is4() || address.Is4In6() {
		family = "IPv4"
	}
	switch address = address.Unmap(); {
	case !address.IsValid():
		return "unknown"
	case address.IsUnspecified():
		return "any " + family
	case address.IsLoopback():
		return "loopback " + family
	case address.IsPrivate():
		return "private " + family
	case address.IsLinkLocalUnicast():
		return "link-local " + family
	case sharedNAT.Contains(address):
		return "carrier NAT " + family
	case slices.ContainsFunc(documentation, func(p netip.Prefix) bool { return p.Contains(address) }):
		return "example " + family
	default:
		return "public " + family
	}
}

var (
	sharedNAT     = netip.MustParsePrefix("100.64.0.0/10")
	documentation = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
	}
)
