// Command netscope shows and measures the state of this computer's network connection.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/DominionWar/NetScope/internal/dnsdiag"
	"github.com/DominionWar/NetScope/internal/health"
	"github.com/DominionWar/NetScope/internal/probe"
	"github.com/DominionWar/NetScope/internal/system"
	"github.com/DominionWar/NetScope/internal/ui"
)

const version = "0.1.0"

const usage = `NetScope %s: a quiet network diagnostic tool

Passive commands, which send nothing:
  status                 adapters, gateway, DNS servers and connections
  connections            TCP connections of this computer
  report                 health report as text, JSON or HTML
  watch                  live view

Active commands, which send small requests only to the hosts you name:
  ping HOST...           latency, loss and jitter (ICMP, or TCP with HOST:PORT)
  dns NAME               ask a DNS server and show its answer
  watch HOST...          live view with round trips
  report --gateway --target HOST --lookup NAME

Measure only hosts you own or are allowed to test. Run 'netscope COMMAND -h' for options.
`

// Exit codes.
const (
	good = iota
	unhealthy
	failed
)

var errUsage = errors.New("usage")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code, err := run(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil && !errors.Is(err, errUsage) {
		fmt.Fprintln(os.Stderr, "error:", err)
	}
	os.Exit(code)
}

func run(ctx context.Context, args []string, out io.Writer) (int, error) {
	if len(args) == 0 {
		_, _ = fmt.Fprintf(out, usage, version)
		return good, nil
	}
	commands := map[string]func(context.Context, []string, io.Writer) (int, error){
		"status": status, "connections": connections, "report": report, "ping": ping, "dns": dns, "watch": watch,
	}
	switch args[0] {
	case "version", "--version":
		_, _ = fmt.Fprintln(out, "NetScope", version)
		return good, nil
	case "help", "-h", "--help":
		_, _ = fmt.Fprintf(out, usage, version)
		return good, nil
	}
	command, ok := commands[args[0]]
	if !ok {
		return failed, fmt.Errorf("unknown command %q; run 'netscope help'", args[0])
	}
	code, err := command(ctx, args[1:], out)
	if errors.Is(err, flag.ErrHelp) {
		return good, errUsage
	}
	return code, err
}

// parse accepts options before and after the arguments.
func parse(flags *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := flags.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errUsage // The flag package has already explained it.
		}
		if flags.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, flags.Arg(0))
		args = flags.Args()[1:]
	}
}

func printJSON(out io.Writer, value any) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func status(_ context.Context, args []string, out io.Writer) (int, error) {
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	addresses := flags.Bool("addresses", false, "show addresses and adapter names")
	if _, err := parse(flags, args); err != nil {
		return failed, err
	}
	snapshot, err := system.Read()
	if err != nil {
		return failed, err
	}
	result := health.Build(snapshot, nil, nil, *addresses)
	if err := result.WriteText(out); err != nil {
		return failed, err
	}
	for _, item := range result.Adapters {
		_, _ = fmt.Fprintf(out, "\n%s  MTU %d\n  %s\n", item.Name, item.MTU, strings.Join(item.Addresses, ", "))
		if c := item.Counters; c != nil {
			_, _ = fmt.Fprintf(out, "  received %s, sent %s, %d errors, %d dropped\n", health.Bytes(c.BytesIn), health.Bytes(c.BytesOut), c.Errors, c.Dropped)
		}
	}
	_, _ = fmt.Fprintf(out, "\nGateways     %s\nDNS servers  %s\n", strings.Join(result.Gateways, ", "), strings.Join(result.DNSServers, ", "))
	for _, text := range result.Missing {
		_, _ = fmt.Fprintln(out, "Not available:", text)
	}
	return level(result), nil
}

func level(result health.Report) int {
	if worst := result.Worst(); worst == health.Warning || worst == health.Problem {
		return unhealthy
	}
	return good
}

func connections(_ context.Context, args []string, out io.Writer) (int, error) {
	flags := flag.NewFlagSet("connections", flag.ContinueOnError)
	list := flags.Bool("list", false, "list every connection with its addresses")
	asJSON := flags.Bool("json", false, "print JSON")
	if _, err := parse(flags, args); err != nil {
		return failed, err
	}
	snapshot, err := system.Read()
	if err != nil {
		return failed, err
	}
	if *asJSON {
		if *list {
			return good, printJSON(out, snapshot.Connections)
		}
		return good, printJSON(out, snapshot.States())
	}
	if *list {
		for _, item := range snapshot.Connections {
			_, _ = fmt.Fprintf(out, "%-13s %-48s %s\n", item.State, item.Local, item.Remote)
		}
		return good, nil
	}
	states := snapshot.States()
	names := make([]string, 0, len(states))
	for name := range states {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int { return states[b] - states[a] })
	for _, name := range names {
		_, _ = fmt.Fprintf(out, "%-13s %d\n", name, states[name])
	}
	return good, nil
}

// probing holds the options that active commands share.
type probing struct {
	count             int
	interval, timeout time.Duration
	four, six         bool
}

func (p *probing) register(flags *flag.FlagSet, count int) {
	flags.IntVar(&p.count, "count", count, "requests for each target")
	flags.DurationVar(&p.interval, "interval", time.Second, "time between requests, at least 200ms")
	flags.DurationVar(&p.timeout, "timeout", 2*time.Second, "time to wait for an answer")
	flags.BoolVar(&p.four, "4", false, "use IPv4 only")
	flags.BoolVar(&p.six, "6", false, "use IPv6 only")
}

func (p *probing) resolve(ctx context.Context, names []string) ([]probe.Target, error) {
	switch {
	case len(names) > probe.MaxTargets:
		return nil, fmt.Errorf("at most %d targets", probe.MaxTargets)
	case p.interval < probe.MinInterval:
		return nil, fmt.Errorf("the interval must be at least %s", probe.MinInterval)
	case p.count < 0 || p.count > probe.MaxCount:
		return nil, fmt.Errorf("the count must be between 1 and %d", probe.MaxCount)
	case p.timeout < 10*time.Millisecond || p.timeout > 30*time.Second:
		return nil, errors.New("the timeout must be between 10ms and 30s")
	case p.four && p.six:
		return nil, errors.New("-4 and -6 exclude each other")
	}
	family := 0
	if p.four {
		family = 4
	} else if p.six {
		family = 6
	}
	var targets []probe.Target
	for _, name := range names {
		target, err := probe.Resolve(ctx, name, family)
		if err != nil {
			return nil, err
		}
		targets = append(targets, target)
	}
	return targets, nil
}

func (p *probing) measure(ctx context.Context, targets []probe.Target) []health.Measurement {
	measurements := make([]health.Measurement, len(targets))
	var group sync.WaitGroup
	for index, target := range targets {
		group.Go(func() {
			results := make(chan probe.Result)
			go probe.Run(ctx, target, max(1, p.count), p.interval, p.timeout, results)
			var series probe.Series
			for result := range results {
				series.Add(result)
			}
			item := health.Measurement{Name: target.Name, Method: target.Method(), Address: target.Address.String(), Stats: series.Stats()}
			if series.LastErr != nil && !errors.Is(series.LastErr, probe.ErrTimeout) {
				item.Error = series.LastErr.Error()
			}
			measurements[index] = item
		})
	}
	group.Wait()
	return measurements
}

func milliseconds(value *float64) string {
	if value == nil {
		return "-"
	}
	return fmt.Sprintf("%.1f", *value)
}

func ping(ctx context.Context, args []string, out io.Writer) (int, error) {
	flags := flag.NewFlagSet("ping", flag.ContinueOnError)
	var options probing
	options.register(flags, 10)
	asJSON := flags.Bool("json", false, "print JSON")
	maxLoss := flags.Float64("max-loss", 0.5, "exit with 1 above this share of lost requests")
	names, err := parse(flags, args)
	if err != nil {
		return failed, err
	}
	if len(names) == 0 {
		return failed, errors.New("name at least one host, for example: netscope ping example.com")
	}
	targets, err := options.resolve(ctx, names)
	if err != nil {
		return failed, err
	}
	measurements := options.measure(ctx, targets)
	code := good
	for _, item := range measurements {
		if item.Stats.Received == 0 || item.Stats.Loss > *maxLoss {
			code = unhealthy
		}
	}
	if *asJSON {
		return code, printJSON(out, measurements)
	}
	_, _ = fmt.Fprintf(out, "%-26s%-9s%6s%8s%9s%9s%9s%9s%9s\n", "Target", "Method", "Sent", "Loss", "Min", "Median", "P95", "Max", "Jitter")
	for _, item := range measurements {
		s := item.Stats
		_, _ = fmt.Fprintf(out, "%-26s%-9s%6d%7.1f%%%9s%9s%9s%9s%9s\n", item.Name, item.Method, s.Sent, s.Loss*100, milliseconds(s.Min),
			milliseconds(s.Median), milliseconds(s.P95), milliseconds(s.Max), milliseconds(s.Jitter))
		if item.Error != "" {
			_, _ = fmt.Fprintln(out, "  last error:", item.Error)
		}
	}
	_, _ = fmt.Fprintln(out, "Times are in milliseconds.")
	return code, nil
}

func servers(text string) ([]netip.AddrPort, error) {
	if text == "" {
		snapshot, err := system.Read()
		if err != nil {
			return nil, err
		}
		if len(snapshot.DNSServers) == 0 {
			return nil, errors.New("no DNS server is configured; name one with --server")
		}
		return []netip.AddrPort{netip.AddrPortFrom(snapshot.DNSServers[0], 53)}, nil
	}
	var result []netip.AddrPort
	for _, part := range strings.Split(text, ",") {
		if address, err := netip.ParseAddr(part); err == nil {
			result = append(result, netip.AddrPortFrom(address, 53))
		} else if endpoint, err := netip.ParseAddrPort(part); err == nil {
			result = append(result, endpoint)
		} else {
			return nil, fmt.Errorf("--server expects addresses, got %q", part)
		}
	}
	if len(result) > probe.MaxTargets {
		return nil, fmt.Errorf("at most %d servers", probe.MaxTargets)
	}
	return result, nil
}

func dns(ctx context.Context, args []string, out io.Writer) (int, error) {
	flags := flag.NewFlagSet("dns", flag.ContinueOnError)
	server := flags.String("server", "", "server address, or several separated by commas (default: the configured one)")
	kind := flags.String("type", "A", "A, AAAA, CNAME, MX, NS, TXT or SOA")
	timeout := flags.Duration("timeout", 3*time.Second, "time to wait for an answer")
	asJSON := flags.Bool("json", false, "print JSON")
	names, err := parse(flags, args)
	if err != nil {
		return failed, err
	}
	if len(names) != 1 {
		return failed, errors.New("name one domain, for example: netscope dns example.com")
	}
	list, err := servers(*server)
	if err != nil {
		return failed, err
	}
	code := good
	answers := []dnsdiag.Answer{}
	for _, address := range list {
		answer, err := dnsdiag.Query(ctx, address, names[0], *kind, *timeout)
		if err != nil {
			if len(list) == 1 {
				return failed, err
			}
			answer.Status = err.Error()
		}
		if answer.Status != "ok" {
			code = unhealthy
		}
		answers = append(answers, answer)
	}
	if *asJSON {
		return code, printJSON(out, answers)
	}
	for _, answer := range answers {
		shown := answer.Server
		if *server == "" {
			shown = "configured server"
		}
		_, _ = fmt.Fprintf(out, "%s %s from %s: %s, %.1f ms over %s\n", answer.Name, answer.Type, shown, answer.Status, answer.DurationMS, answer.Transport)
		for _, record := range answer.Records {
			_, _ = fmt.Fprintf(out, "  %-6s %-44s TTL %d\n", record.Type, printable(record.Value), record.TTL)
		}
	}
	return code, nil
}

// printable keeps control characters of a DNS record out of the terminal.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return '·'
		}
		return r
	}, text)
}

func report(ctx context.Context, args []string, out io.Writer) (int, error) {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	var options probing
	options.register(flags, 10)
	format := flags.String("format", "text", "text, json or html")
	path := flags.String("out", "", "write to this new file")
	addresses := flags.Bool("addresses", false, "include addresses and names")
	gateway := flags.Bool("gateway", false, "measure the default gateway")
	target := flags.String("target", "", "measure these hosts, separated by commas")
	lookup := flags.String("lookup", "", "look up this name with the configured DNS server")
	demo := flags.Bool("demo", false, "use invented sample data")
	if _, err := parse(flags, args); err != nil {
		return failed, err
	}
	if !slices.Contains([]string{"text", "json", "html"}, *format) {
		return failed, fmt.Errorf("unknown format %q", *format)
	}
	read := system.Read
	if *demo {
		if *gateway || *target != "" || *lookup != "" {
			return failed, errors.New("--demo measures nothing, so it cannot be combined with active tests")
		}
		read = system.Demo()
	}
	snapshot, err := read()
	if err != nil {
		return failed, err
	}
	var names []string
	if *target != "" {
		names = strings.Split(*target, ",")
	}
	targets, err := options.resolve(ctx, names)
	if err != nil {
		return failed, err
	}
	if *gateway && len(snapshot.Gateways) > 0 {
		targets = append([]probe.Target{{Name: "Gateway", Address: snapshot.Gateways[0].Address}}, targets...)
	}
	var answers []dnsdiag.Answer
	if *lookup != "" {
		list, err := servers("")
		if err != nil {
			return failed, err
		}
		answer, err := dnsdiag.Query(ctx, list[0], *lookup, "A", options.timeout)
		if err != nil {
			answer.Status = "no answer"
		}
		answers = append(answers, answer)
	}
	result := health.Build(snapshot, options.measure(ctx, targets), answers, *addresses)
	if *path != "" {
		file, err := os.OpenFile(*path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return failed, err
		}
		defer func() { _ = file.Close() }()
		out = file
	}
	write := map[string]func(io.Writer) error{"text": result.WriteText, "json": result.WriteJSON, "html": result.WriteHTML}[*format]
	return level(result), write(out)
}

func watch(ctx context.Context, args []string, _ io.Writer) (int, error) {
	flags := flag.NewFlagSet("watch", flag.ContinueOnError)
	var options probing
	options.register(flags, 0)
	demo := flags.Bool("demo", false, "show invented sample data")
	names, err := parse(flags, args)
	if err != nil {
		return failed, err
	}
	targets, err := options.resolve(ctx, names)
	if err != nil {
		return failed, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	read := system.Read
	if *demo {
		read = system.Demo()
	}
	program := tea.NewProgram(ui.New(read, targets, *demo), tea.WithContext(ctx))
	for index, target := range targets {
		results := make(chan probe.Result)
		go probe.Run(ctx, target, options.count, options.interval, options.timeout, results)
		go func() {
			for result := range results {
				program.Send(ui.Measured{Target: index, Result: result})
			}
		}()
	}
	if _, err := program.Run(); err != nil && !errors.Is(err, tea.ErrProgramKilled) {
		return failed, err
	}
	return good, nil
}
