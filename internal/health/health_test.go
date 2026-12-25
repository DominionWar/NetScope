package health

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/DominionWar/NetScope/internal/dnsdiag"
	"github.com/DominionWar/NetScope/internal/probe"
	"github.com/DominionWar/NetScope/internal/system"
)

func number(value float64) *float64 { return &value }

func sample() system.Snapshot {
	return system.Snapshot{
		Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Interfaces: []system.Interface{{
			Index: 3, Name: "secret-adapter", Up: true, MTU: 1500, Hardware: "00:00:5e:00:53:01",
			Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.77.5/24"), netip.MustParsePrefix("192.168.78.5/24")},
			Counters:  &system.Counters{BytesIn: 5 << 20, BytesOut: 900, PacketsIn: 10000, PacketsOut: 100},
		}},
		Gateways:    []system.Gateway{{Interface: 3, Address: netip.MustParseAddr("192.168.77.1")}},
		DNSServers:  []netip.Addr{netip.MustParseAddr("203.0.113.53")},
		Connections: []system.Connection{{State: "established", Remote: netip.MustParseAddrPort("203.0.113.9:443")}},
	}
}

func measured() []Measurement {
	return []Measurement{
		{Name: "Gateway", Method: "ICMP", Address: "192.168.77.1", Stats: probe.Stats{Sent: 10, Received: 10, Median: number(1)}},
		{Name: "secret-host.example", Method: "ICMP", Address: "203.0.113.10", Stats: probe.Stats{Sent: 10, Loss: 1}, Error: "dial 203.0.113.10"},
	}
}

func TestReportsHideIdentity(t *testing.T) {
	answers := []dnsdiag.Answer{{Name: "secret-name.example", Server: "203.0.113.53:53", Status: "ok", DurationMS: 5}}
	secrets := []string{"192.168.", "203.0.113", "secret-", "00:00:5e", "<script>"}
	for _, format := range []func(Report, *bytes.Buffer) error{
		func(r Report, out *bytes.Buffer) error { return r.WriteText(out) },
		func(r Report, out *bytes.Buffer) error { return r.WriteJSON(out) },
		func(r Report, out *bytes.Buffer) error { return r.WriteHTML(out) },
	} {
		var out bytes.Buffer
		if err := format(Build(sample(), measured(), answers, false), &out); err != nil {
			t.Fatal(err)
		}
		for _, secret := range secrets {
			if strings.Contains(out.String(), secret) {
				t.Errorf("the report reveals %q", secret)
			}
		}
	}
	original := measured()
	Build(sample(), original, nil, false)
	if original[1].Name != "secret-host.example" {
		t.Error("the caller's data was changed")
	}
}

func TestReportWithAddresses(t *testing.T) {
	snapshot := sample()
	snapshot.Interfaces[0].Name = "<script>alert(1)</script>"
	var out bytes.Buffer
	if err := Build(snapshot, measured(), nil, true).WriteHTML(&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "192.168.77.1") || !strings.Contains(text, "Share it with care") || strings.Contains(text, "<script>") {
		t.Error("addresses are missing or names are not escaped")
	}
	if strings.Contains(text, "00:00:5e") {
		t.Error("hardware addresses never belong in a report")
	}
}

func TestFindings(t *testing.T) {
	find := func(findings []Finding, title string) Level {
		for _, finding := range findings {
			if finding.Title == title {
				return finding.Level
			}
		}
		return ""
	}
	good := Check(sample(), measured(), nil)
	for title, want := range map[string]Level{"Adapter": OK, "Gateway": OK, "DNS servers": OK, "Packet errors": OK, "Target 2": Problem} {
		if got := find(good, title); got != want {
			t.Errorf("%s: got %s, want %s", title, got, want)
		}
	}
	broken := sample()
	broken.Gateways, broken.DNSServers = nil, nil
	broken.Interfaces[0].Counters.Errors = 500
	findings := Check(broken, []Measurement{
		{Name: "x", Stats: probe.Stats{Sent: 100, Received: 90, Loss: 0.1, Median: number(5)}},
		{Name: "y", Stats: probe.Stats{Sent: 9, Received: 9, Median: number(5), Jitter: number(45)}},
	}, []dnsdiag.Answer{{Status: "refused"}, {Status: "ok", DurationMS: 900}})
	for title, want := range map[string]Level{"Gateway": Problem, "DNS servers": Problem, "Packet errors": Warning, "Target 1": Warning, "Target 2": Warning, "DNS lookup": Problem} {
		if got := find(findings, title); got != want {
			t.Errorf("%s: got %s, want %s", title, got, want)
		}
	}
	broken.Missing = []string{"gateways and DNS servers: denied"}
	if got := find(Check(broken, nil, nil), "Gateway"); got != Unknown {
		t.Errorf("an unreadable gateway is %s, not missing", got)
	}
	if got := find(Check(system.Snapshot{}, nil, nil), "Adapter"); got != Problem {
		t.Errorf("got %s", got)
	}
	if Build(sample(), nil, nil, false).Worst() != OK || (Report{Findings: findings}).Worst() != Problem {
		t.Error("the worst level is wrong")
	}
}

func TestGroupedAndBytes(t *testing.T) {
	if got := grouped([]string{"b", "a", "b"}); strings.Join(got, "|") != "2 × b|a" {
		t.Errorf("got %q", got)
	}
	for value, want := range map[uint64]string{0: "0 B", 1023: "1023 B", 1536: "1.5 KiB", 3 << 30: "3.0 GiB"} {
		if got := Bytes(value); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
