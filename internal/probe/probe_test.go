package probe

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

func series(values ...float64) *Series {
	s := &Series{}
	for _, value := range values {
		if value < 0 {
			s.Add(Result{Error: ErrTimeout})
		} else {
			s.Add(Result{RTT: time.Duration(value * float64(time.Millisecond))})
		}
	}
	return s
}

func TestStats(t *testing.T) {
	stats := series(10, 14, -1, 20, 18).Stats()
	near := func(name string, got *float64, want float64) {
		if got == nil || math.Abs(*got-want) > 1e-9 {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
	if stats.Sent != 5 || stats.Received != 4 || math.Abs(stats.Loss-0.2) > 1e-9 {
		t.Errorf("got %+v", stats)
	}
	near("min", stats.Min, 10)
	near("median", stats.Median, 14)
	near("mean", stats.Mean, 15.5)
	near("p95", stats.P95, 20)
	near("jitter", stats.Jitter, 3) // |14-10| and |18-20|; the lost request separates 14 and 20.
	if lost := series(-1, -1).Stats(); lost.Loss != 1 || lost.Median != nil || lost.Jitter != nil {
		t.Errorf("got %+v", lost)
	}
	if empty := (&Series{}).Stats(); empty.Loss != 0 || empty.Median != nil {
		t.Errorf("got %+v", empty)
	}
}

func TestHistoryIsBounded(t *testing.T) {
	s := &Series{}
	for range keep + 10 {
		s.Add(Result{RTT: time.Millisecond})
	}
	if len(s.History) != keep || s.Stats().Sent != keep+10 {
		t.Errorf("kept %d of %d", len(s.History), s.Stats().Sent)
	}
}

func TestResolveRefusesRanges(t *testing.T) {
	for _, text := range []string{"", "192.0.2.0/24", "192.0.2.*", "a,b", "224.0.0.1", "255.255.255.255", "0.0.0.0", "ff02::1", "host:0", "host:99999"} {
		if _, err := Resolve(t.Context(), text, 0); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
	for text, want := range map[string]Target{
		"127.0.0.1":      {Name: "127.0.0.1", Address: netip.MustParseAddr("127.0.0.1")},
		"127.0.0.1:8080": {Name: "127.0.0.1:8080", Address: netip.MustParseAddr("127.0.0.1"), Port: 8080},
		"[::1]:443":      {Name: "[::1]:443", Address: netip.IPv6Loopback(), Port: 443},
		"::1":            {Name: "::1", Address: netip.IPv6Loopback()},
	} {
		if got, err := Resolve(t.Context(), text, 0); err != nil || got != want {
			t.Errorf("%s: got %+v, %v", text, got, err)
		}
	}
	if _, err := Resolve(t.Context(), "127.0.0.1", 6); err == nil {
		t.Error("an IPv4 address was accepted as IPv6")
	}
}

func TestTCP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Address: netip.MustParseAddr("127.0.0.1"), Port: listener.Addr().(*net.TCPAddr).AddrPort().Port()}
	if rtt, err := Once(t.Context(), target, time.Second); err != nil || rtt <= 0 || rtt > time.Second {
		t.Errorf("got %v, %v", rtt, err)
	}
	_ = listener.Close()
	if _, err := Once(t.Context(), target, 3*time.Second); err == nil {
		t.Error("a closed port answered")
	}
}

func TestEchoLoopback(t *testing.T) {
	rtt, err := Once(t.Context(), Target{Address: netip.MustParseAddr("127.0.0.1")}, time.Second)
	if err != nil && runtime.GOOS != "windows" {
		t.Skip("this system does not allow unprivileged ICMP:", err)
	}
	if err != nil || rtt <= 0 || rtt > 500*time.Millisecond {
		t.Errorf("got %v, %v", rtt, err)
	}
}

func TestRunRespectsPaceCountAndStop(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	target := Target{Address: netip.MustParseAddr("127.0.0.1"), Port: listener.Addr().(*net.TCPAddr).AddrPort().Port()}
	results := make(chan Result)
	start := time.Now()
	go Run(t.Context(), target, 3, time.Nanosecond, time.Second, results) // The minimum interval applies.
	count := 0
	for range results {
		count++
	}
	if elapsed := time.Since(start); count != 3 || elapsed < 2*MinInterval-20*time.Millisecond {
		t.Errorf("%d results in %v", count, elapsed)
	}
	ctx, cancel := context.WithCancel(t.Context())
	results = make(chan Result)
	go Run(ctx, target, 0, MinInterval, time.Second, results)
	if first := <-results; errors.Is(first.Error, context.Canceled) {
		t.Error(first.Error)
	}
	cancel()
	for range results { // Ends, because Run closes the channel.
	}
}
