// Package probe measures round trips to hosts that the user names. It is deliberately slow: one small request at a time
// for each target.
package probe

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Limits that keep the tool a diagnostic instrument.
const (
	MinInterval = 200 * time.Millisecond
	MaxTargets  = 8
	MaxCount    = 3600
	keep        = 3600
)

// Target is one resolved destination.
type Target struct {
	Name    string     `json:"name"`
	Address netip.Addr `json:"address"`
	// Port selects a TCP connection in place of an ICMP echo.
	Port uint16 `json:"port,omitempty"`
}

// Method names what is measured.
func (t Target) Method() string {
	if t.Port != 0 {
		return "TCP " + strconv.Itoa(int(t.Port))
	}
	return "ICMP"
}

// Resolve turns "host", "host:port" or an address into a target. Network ranges are refused.
func Resolve(ctx context.Context, text string, family int) (Target, error) {
	if strings.ContainsAny(text, "/*, ") || text == "" {
		return Target{}, fmt.Errorf("%q is not a single host; NetScope does not scan ranges", text)
	}
	target := Target{Name: text}
	host := text
	if _, err := netip.ParseAddr(text); err != nil {
		if name, port, err := net.SplitHostPort(text); err == nil {
			number, err := strconv.ParseUint(port, 10, 16)
			if err != nil || number == 0 {
				return target, fmt.Errorf("invalid port in %q", text)
			}
			host, target.Port = name, uint16(number)
		}
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		network := map[int]string{0: "ip", 4: "ip4", 6: "ip6"}[family]
		found, err := net.DefaultResolver.LookupNetIP(ctx, network, host)
		if err != nil {
			return target, fmt.Errorf("cannot resolve %q: %w", host, err)
		}
		address = found[0]
	}
	address = address.Unmap()
	if family == 4 && !address.Is4() || family == 6 && !address.Is6() {
		return target, fmt.Errorf("%q has no IPv%d address", text, family)
	}
	if address.IsMulticast() || address.IsUnspecified() || address == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return target, fmt.Errorf("%q does not name a single host", text)
	}
	target.Address = address
	return target, nil
}

// ErrTimeout means that no answer came in time. It counts as loss.
var ErrTimeout = errors.New("no answer")

// Once measures one round trip.
func Once(ctx context.Context, target Target, timeout time.Duration) (time.Duration, error) {
	if target.Port == 0 {
		return echo(ctx, target.Address, timeout)
	}
	dialer := net.Dialer{Timeout: timeout}
	start := stamp()
	connection, err := dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(target.Address, target.Port).String())
	elapsed := since(start)
	if err != nil {
		var problem net.Error
		if errors.As(err, &problem) && problem.Timeout() {
			return 0, ErrTimeout
		}
		return 0, err
	}
	return elapsed, connection.Close()
}

// Result is the outcome of one request.
type Result struct {
	Time  time.Time
	RTT   time.Duration
	Error error
}

// Run probes the target until count results were sent or the context ends. A count of 0 has no end.
func Run(ctx context.Context, target Target, count int, interval, timeout time.Duration, results chan<- Result) {
	defer close(results)
	ticker := time.NewTicker(max(interval, MinInterval))
	defer ticker.Stop()
	for sent := 0; count == 0 || sent < count; sent++ {
		if sent > 0 {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
		start := time.Now()
		rtt, err := Once(ctx, target, timeout)
		if ctx.Err() != nil {
			return // Stopped by the user, not lost.
		}
		select {
		case results <- Result{Time: start, RTT: rtt, Error: err}:
		case <-ctx.Done():
			return
		}
	}
}

// Series collects results of one target.
type Series struct {
	sent, received int
	// History holds the latest round trips in milliseconds. NaN is a lost request.
	History []float64
	LastErr error
}

// Add records a result.
func (s *Series) Add(result Result) {
	s.sent++
	value := math.NaN()
	s.LastErr = result.Error
	if result.Error == nil {
		s.received++
		value = float64(result.RTT) / float64(time.Millisecond)
	}
	s.History = append(s.History, value)
	if len(s.History) > keep {
		s.History = s.History[1:]
	}
}

// Stats summarises a series. Times are in milliseconds and nil when nothing was received.
type Stats struct {
	Sent     int      `json:"sent"`
	Received int      `json:"received"`
	Loss     float64  `json:"loss"`
	Min      *float64 `json:"min_ms"`
	Median   *float64 `json:"median_ms"`
	Mean     *float64 `json:"mean_ms"`
	P95      *float64 `json:"p95_ms"`
	Max      *float64 `json:"max_ms"`
	// Jitter is the mean difference between neighbouring answers.
	Jitter *float64 `json:"jitter_ms"`
}

// Stats computes the summary.
func (s *Series) Stats() Stats {
	stats := Stats{Sent: s.sent, Received: s.received}
	if s.sent > 0 {
		stats.Loss = 1 - float64(s.received)/float64(s.sent)
	}
	var values []float64
	var changes, sum float64
	pairs := 0
	previous := math.NaN()
	for _, value := range s.History {
		if !math.IsNaN(value) {
			values = append(values, value)
			sum += value
			if !math.IsNaN(previous) {
				changes += math.Abs(value - previous)
				pairs++
			}
		}
		previous = value // A gap ends the pair, so loss does not count as jitter.
	}
	if len(values) == 0 {
		return stats
	}
	slices.Sort(values)
	rank := func(share float64) *float64 { return &values[max(0, int(math.Ceil(share*float64(len(values))))-1)] }
	mean := sum / float64(len(values))
	stats.Min, stats.Median, stats.Mean, stats.P95, stats.Max = &values[0], rank(0.5), &mean, rank(0.95), &values[len(values)-1]
	if pairs > 0 {
		jitter := changes / float64(pairs)
		stats.Jitter = &jitter
	}
	return stats
}
