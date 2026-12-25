// Package health turns measurements into findings and reports that are safe to share.
package health

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/DominionWar/NetScope/internal/dnsdiag"
	"github.com/DominionWar/NetScope/internal/probe"
	"github.com/DominionWar/NetScope/internal/system"
)

// Level of a finding, from good to bad.
type Level string

// Levels.
const (
	OK      Level = "ok"
	Unknown Level = "unknown"
	Warning Level = "warning"
	Problem Level = "problem"
)

// Finding is one checked fact.
type Finding struct {
	Level Level  `json:"level"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

// Measurement is an active test of one target.
type Measurement struct {
	Name    string      `json:"name"`
	Method  string      `json:"method"`
	Address string      `json:"address"`
	Stats   probe.Stats `json:"stats"`
	Error   string      `json:"error,omitempty"`
}

// Adapter is an interface as shown in a report.
type Adapter struct {
	Name      string           `json:"name"`
	Up        bool             `json:"up"`
	MTU       int              `json:"mtu"`
	Addresses []string         `json:"addresses"`
	Counters  *system.Counters `json:"counters,omitempty"`
}

// Report is a complete health report.
type Report struct {
	Created      time.Time        `json:"created"`
	Findings     []Finding        `json:"findings"`
	Adapters     []Adapter        `json:"adapters"`
	Gateways     []string         `json:"gateways"`
	DNSServers   []string         `json:"dns_servers"`
	Connections  map[string]int   `json:"connections"`
	Measurements []Measurement    `json:"measurements"`
	DNS          []dnsdiag.Answer `json:"dns,omitempty"`
	Missing      []string         `json:"missing,omitempty"`
	Addresses    bool             `json:"addresses_included"`
}

// Build evaluates a snapshot and optional measurements. Unless addresses is set, the report contains no address, host
// name, adapter name or DNS answer, only kinds such as "private IPv4".
func Build(snapshot system.Snapshot, measurements []Measurement, answers []dnsdiag.Answer, addresses bool) Report {
	report := Report{
		Created: snapshot.Time.UTC().Truncate(time.Second), Findings: Check(snapshot, measurements, answers),
		Adapters: []Adapter{}, Gateways: []string{}, DNSServers: []string{}, Connections: snapshot.States(),
		Measurements: slices.Clone(measurements), Missing: snapshot.Missing, Addresses: addresses,
	}
	show := func(address netip.Addr) string {
		if addresses {
			return address.String()
		}
		return system.Kind(address)
	}
	for index, item := range snapshot.Active() {
		adapter := Adapter{Name: item.Name, Up: item.Up, MTU: item.MTU, Counters: item.Counters, Addresses: []string{}}
		if !addresses {
			adapter.Name = fmt.Sprintf("Adapter %d", index+1)
		}
		for _, prefix := range item.Addresses {
			adapter.Addresses = append(adapter.Addresses, show(prefix.Addr()))
		}
		adapter.Addresses = grouped(adapter.Addresses)
		report.Adapters = append(report.Adapters, adapter)
	}
	for _, gateway := range snapshot.Gateways {
		report.Gateways = append(report.Gateways, show(gateway.Address))
	}
	for _, server := range snapshot.DNSServers {
		report.DNSServers = append(report.DNSServers, show(server))
	}
	report.Gateways, report.DNSServers = grouped(report.Gateways), grouped(report.DNSServers)
	if addresses {
		report.DNS = answers
		return report
	}
	for index := range report.Measurements {
		item := &report.Measurements[index]
		if address, err := netip.ParseAddr(item.Address); err == nil {
			item.Address = system.Kind(address)
		}
		if item.Name != "Gateway" {
			item.Name = fmt.Sprintf("Target %d", index+1)
		}
		if item.Error != "" {
			item.Error = "failed; use --addresses for details"
		}
	}
	return report
}

// grouped joins equal entries, as in "2 × private IPv4".
func grouped(items []string) []string {
	result, counts := []string{}, map[string]int{}
	for _, item := range items {
		if counts[item]++; counts[item] == 1 {
			result = append(result, item)
		}
	}
	for index, item := range result {
		if counts[item] > 1 {
			result[index] = fmt.Sprintf("%d × %s", counts[item], item)
		}
	}
	return result
}

// Check derives findings. Thresholds are stated in the text, so that a reader can disagree with them.
func Check(snapshot system.Snapshot, measurements []Measurement, answers []dnsdiag.Answer) []Finding {
	var findings []Finding
	add := func(level Level, title, text string, values ...any) {
		findings = append(findings, Finding{level, title, fmt.Sprintf(text, values...)})
	}
	active := snapshot.Active()
	if len(active) == 0 {
		add(Problem, "Adapter", "No adapter is connected with a usable address.")
	} else {
		add(OK, "Adapter", "%d connected with a usable address.", len(active))
	}
	unreadable := func(part string) bool {
		return slices.ContainsFunc(snapshot.Missing, func(text string) bool { return strings.HasPrefix(text, part) })
	}
	switch {
	case len(snapshot.Gateways) > 0:
		add(OK, "Gateway", "A default route is present.")
	case unreadable("gateways"):
		add(Unknown, "Gateway", "The default route could not be read.")
	default:
		add(Problem, "Gateway", "There is no default route, so only the local network can be reached.")
	}
	switch {
	case len(snapshot.DNSServers) > 0:
		add(OK, "DNS servers", "%d configured.", len(snapshot.DNSServers))
	case unreadable("gateways"):
		add(Unknown, "DNS servers", "The configuration could not be read.")
	default:
		add(Problem, "DNS servers", "None is configured, so names cannot be resolved.")
	}
	var packets, faults uint64
	counted := false
	for _, item := range active {
		if item.Counters != nil {
			counted = true
			packets += item.Counters.PacketsIn + item.Counters.PacketsOut
			faults += item.Counters.Errors + item.Counters.Dropped
		}
	}
	switch {
	case !counted || packets == 0:
		add(Unknown, "Packet errors", "No counters are available.")
	case float64(faults)/float64(packets) > 0.001:
		add(Warning, "Packet errors", "%d of %d packets had errors or were dropped, more than 0.1%%.", faults, packets)
	default:
		add(OK, "Packet errors", "%d of %d packets had errors or were dropped.", faults, packets)
	}
	for index, item := range measurements {
		title := item.Name
		if title != "Gateway" {
			title = fmt.Sprintf("Target %d", index+1)
		}
		stats := item.Stats
		switch {
		case stats.Received == 0:
			add(Problem, title, "No answer to %d requests. Some hosts never answer ICMP.", stats.Sent)
		case stats.Loss > 0.02:
			add(Warning, title, "%.0f%% of %d requests were lost, more than 2%%.", stats.Loss*100, stats.Sent)
		case stats.Jitter != nil && *stats.Jitter > 30:
			add(Warning, title, "Jitter is %.0f ms, more than 30 ms, which disturbs calls and games.", *stats.Jitter)
		default:
			add(OK, title, "Median %.1f ms, no notable loss.", *stats.Median)
		}
	}
	for _, answer := range answers {
		switch {
		case answer.Status != "ok":
			add(Problem, "DNS lookup", "The configured server answered: %s.", answer.Status)
		case answer.DurationMS > 200:
			add(Warning, "DNS lookup", "It took %.0f ms, more than 200 ms.", answer.DurationMS)
		default:
			add(OK, "DNS lookup", "Answered in %.0f ms.", answer.DurationMS)
		}
	}
	return findings
}

// Worst returns the most serious level.
func (r Report) Worst() Level {
	order := []Level{OK, Unknown, Warning, Problem}
	worst := OK
	for _, finding := range r.Findings {
		if slices.Index(order, finding.Level) > slices.Index(order, worst) {
			worst = finding.Level
		}
	}
	return worst
}

// WriteText prints findings for a terminal.
func (r Report) WriteText(out io.Writer) error {
	for _, finding := range r.Findings {
		if _, err := fmt.Fprintf(out, "%-8s  %-14s  %s\n", finding.Level, finding.Title, finding.Text); err != nil {
			return err
		}
	}
	return nil
}

// WriteJSON prints the whole report.
func (r Report) WriteJSON(out io.Writer) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(r)
}

//go:embed report.html
var page string

var pageTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"ms": func(value *float64) string {
		if value == nil {
			return "-"
		}
		return fmt.Sprintf("%.1f ms", *value)
	},
	"percent": func(value float64) string { return fmt.Sprintf("%.1f%%", value*100) },
	"bytes":   Bytes,
	"join":    func(items []string) string { return strings.Join(items, ", ") },
}).Parse(page))

// WriteHTML writes one page without scripts or external files.
func (r Report) WriteHTML(out io.Writer) error { return pageTemplate.Execute(out, r) }

// Bytes formats a size.
func Bytes(value uint64) string {
	number, units := float64(value), []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	unit := 0
	for ; number >= 1024 && unit < len(units)-1; unit++ {
		number /= 1024
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", value)
	}
	return fmt.Sprintf("%.1f %s", number, units[unit])
}
