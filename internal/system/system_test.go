package system

import (
	"net/netip"
	"testing"
	"time"
)

const netDev = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:    1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0
  eth0: 5000000    4000    1    2    0     0          0         7   300000    2500    3    4    0     0       0          0
`

func TestParseNetDev(t *testing.T) {
	counters, err := ParseNetDev(netDev)
	want := Counters{BytesIn: 5000000, BytesOut: 300000, PacketsIn: 4000, PacketsOut: 2500, Errors: 4, Dropped: 6}
	if err != nil || len(counters) != 2 || counters["eth0"] != want {
		t.Fatalf("got %+v, %v", counters, err)
	}
	for _, text := range []string{"eth0: 1 2 3", "eth0: a b c d e f g h i j k l m n o p"} {
		if _, err := ParseNetDev(text); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func TestParseRoutes(t *testing.T) {
	routes := ParseRoute4("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t000200C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")
	if len(routes) != 1 || routes[0].Address != netip.MustParseAddr("192.0.2.1") || routes[0].Interface != "eth0" {
		t.Errorf("IPv4: %+v", routes)
	}
	routes = ParseRoute6("00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n" +
		"20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n" +
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n")
	if len(routes) != 1 || routes[0].Address != netip.MustParseAddr("fe80::1") {
		t.Errorf("IPv6: %+v", routes)
	}
	servers := ParseResolvConf("# comment\nnameserver 192.0.2.53\nsearch example.com\nnameserver 2001:db8::53\nnameserver nonsense\n")
	if len(servers) != 2 || servers[1] != netip.MustParseAddr("2001:db8::53") {
		t.Errorf("DNS: %v", servers)
	}
}

func TestParseTCP(t *testing.T) {
	connections := ParseTCP("  sl  local_address rem_address   st tx_queue\n" +
		"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000\n" +
		"   1: 010200C0:A001 0A6433C6:01BB 01 00000000:00000000\n" +
		"   2: 000080FE00000000FF005450B6BAFFFE:01BB 00000000000000000000000000000000:0000 FF 0\n" +
		"   3: broken\n")
	if len(connections) != 3 {
		t.Fatalf("got %+v", connections)
	}
	if c := connections[0]; c.State != "listening" || c.Local.String() != "127.0.0.1:8080" {
		t.Errorf("got %+v", c)
	}
	if c := connections[1]; c.State != "established" || c.Remote.String() != "198.51.100.10:443" {
		t.Errorf("got %+v", c)
	}
	if c := connections[2]; c.State != "unknown" || c.Local.Addr() != netip.MustParseAddr("fe80::5054:ff:feff:bab6") {
		t.Errorf("got %+v", c)
	}
}

func FuzzParsers(f *testing.F) {
	f.Add(netDev)
	f.Add("0: 0100007F:1F90 00000000:0000 0A")
	f.Fuzz(func(_ *testing.T, text string) {
		_, _ = ParseNetDev(text)
		ParseRoute4(text)
		ParseRoute6(text)
		ParseTCP(text)
		ParseResolvConf(text)
	})
}

func TestRatesIgnoreResets(t *testing.T) {
	at := func(second int, in, out uint64) Snapshot {
		return Snapshot{Time: time.Unix(int64(second), 0), Interfaces: []Interface{{Index: 1, Counters: &Counters{BytesIn: in, BytesOut: out}}, {Index: 2}}}
	}
	if got := Rates(at(0, 100, 50), at(2, 300, 60))[1]; got != (Rate{In: 100, Out: 5}) {
		t.Errorf("got %+v", got)
	}
	if got := Rates(at(0, 100, 50), at(2, 10, 60)); len(got) != 0 {
		t.Errorf("a counter reset produced %+v", got)
	}
	if got := Rates(at(2, 1, 1), at(2, 2, 2)); len(got) != 0 {
		t.Errorf("no time passed, but got %+v", got)
	}
}

func TestKind(t *testing.T) {
	for text, want := range map[string]string{
		"192.168.1.5": "private IPv4", "::ffff:10.0.0.1": "private IPv4", "8.8.8.8": "public IPv4", "100.64.0.9": "carrier NAT IPv4",
		"169.254.1.1": "link-local IPv4", "fe80::1": "link-local IPv6", "fd00::1": "private IPv6", "2001:db8::1": "example IPv6", "2606:4700::1111": "public IPv6", "::1": "loopback IPv6",
	} {
		if got := Kind(netip.MustParseAddr(text)); got != want {
			t.Errorf("%s: got %q, want %q", text, got, want)
		}
	}
	if Kind(netip.Addr{}) != "unknown" {
		t.Error("an invalid address must be unknown")
	}
}

func TestReadThisComputer(t *testing.T) {
	snapshot, err := Read()
	if err != nil || len(snapshot.Interfaces) == 0 {
		t.Fatalf("no interfaces: %v", err)
	}
	for _, item := range snapshot.Active() {
		if item.Loopback || !item.Up {
			t.Errorf("an unusable adapter is active: index %d", item.Index)
		}
	}
}

func TestDemoUsesReservedAddresses(t *testing.T) {
	read := Demo()
	first, _ := read()
	second, _ := read()
	if len(first.Active()) != 2 || second.Interfaces[0].Counters.BytesIn < first.Interfaces[0].Counters.BytesIn {
		t.Error("the sample data is not usable")
	}
	for _, item := range first.Interfaces {
		for _, prefix := range item.Addresses {
			if !netip.MustParsePrefix("192.0.2.0/24").Contains(prefix.Addr()) && !netip.MustParsePrefix("2001:db8::/32").Contains(prefix.Addr()) {
				t.Errorf("%s is not reserved for documentation", prefix)
			}
		}
	}
}

func BenchmarkRead(b *testing.B) {
	for b.Loop() {
		if _, err := Read(); err != nil {
			b.Fatal(err)
		}
	}
}
