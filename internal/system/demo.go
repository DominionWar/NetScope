package system

import (
	"math"
	"net/netip"
	"time"
)

// Demo returns a reader of invented data, for screenshots and for trying the program without showing your own network.
// The addresses are reserved for documentation.
func Demo() func() (Snapshot, error) {
	start := time.Now()
	var in, out float64
	previous := start
	return func() (Snapshot, error) {
		now := time.Now()
		step, age := now.Sub(previous).Seconds(), now.Sub(start).Seconds()
		previous = now
		in += step * 1.4e6 * (1.7 + math.Sin(age/3) + 0.4*math.Sin(age*1.7))
		out += step * 1.8e5 * (1.3 + math.Cos(age/4))
		connection := func(state string, count int) (list []Connection) {
			for range count {
				list = append(list, Connection{State: state, Local: netip.MustParseAddrPort("192.0.2.10:50000"), Remote: netip.MustParseAddrPort("198.51.100.20:443")})
			}
			return list
		}
		return Snapshot{
			Time: now,
			Interfaces: []Interface{
				{Index: 1, Name: "Sample Ethernet", Up: true, MTU: 1500,
					Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24"), netip.MustParsePrefix("2001:db8::10/64")},
					Counters:  &Counters{BytesIn: 9e8 + uint64(in), BytesOut: 6e7 + uint64(out), PacketsIn: 712_000, PacketsOut: 288_000, Dropped: 12}},
				{Index: 2, Name: "Sample Wi-Fi", Up: true, MTU: 1500, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.77/24")},
					Counters: &Counters{BytesIn: 4e6 + uint64(in/90), BytesOut: 1e6 + uint64(out/60), PacketsIn: 9_000, PacketsOut: 4_000}},
			},
			Gateways:    []Gateway{{Interface: 1, Address: netip.MustParseAddr("192.0.2.1")}},
			DNSServers:  []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::53")},
			Connections: append(connection("established", 23), connection("listening", 6)...),
		}, nil
	}
}
