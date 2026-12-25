// Package ui is the live terminal view.
package ui

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/DominionWar/NetScope/internal/health"
	"github.com/DominionWar/NetScope/internal/probe"
	"github.com/DominionWar/NetScope/internal/system"
)

var (
	accent = lipgloss.NewStyle().Foreground(lipgloss.Color("#b6f03c")).Bold(true)
	soft   = lipgloss.NewStyle().Foreground(lipgloss.Color("#8da0b8"))
	bad    = lipgloss.NewStyle().Foreground(lipgloss.Color("#ff8f6b")).Bold(true)
	blue   = lipgloss.NewStyle().Foreground(lipgloss.Color("#6cc7ff"))
)

// Refresh is how often the local state is read.
const Refresh = time.Second

type (
	tick     time.Time
	snapshot struct {
		value system.Snapshot
		err   error
	}
	// Measured reports one round trip for the target with this index.
	Measured struct {
		Target int
		Result probe.Result
	}
)

// Model is the state of the view.
type Model struct {
	read          func() (system.Snapshot, error)
	targets       []probe.Target
	series        []probe.Series
	now           system.Snapshot
	rates         map[int]system.Rate
	history       map[int][]float64
	err           error
	width, height int
	addresses     bool
	paused        bool
	demo          bool
}

// New creates the view. Addresses are hidden until the user presses a key.
func New(read func() (system.Snapshot, error), targets []probe.Target, demo bool) Model {
	return Model{demo: demo, read: read, targets: targets, series: make([]probe.Series, len(targets)), history: map[int][]float64{}, width: 100, height: 30}
}

// Init starts reading.
func (m Model) Init() tea.Cmd { return m.load() }

func (m Model) load() tea.Cmd {
	return func() tea.Msg {
		value, err := m.read()
		return snapshot{value, err}
	}
}

// Update handles one event.
func (m Model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch message := message.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = message.Width, message.Height
	case tea.KeyPressMsg:
		switch message.String() {
		case "q", "esc", "ctrl+c":
			return m, tea.Quit
		case "a":
			m.addresses = !m.addresses
		case "p", "space":
			m.paused = !m.paused
		}
	case tick:
		return m, m.load()
	case snapshot:
		if m.err = message.err; m.err == nil && !m.paused {
			m.rates = system.Rates(m.now, message.value)
			for index, rate := range m.rates {
				m.history[index] = last(append(m.history[index], rate.In+rate.Out), 200)
			}
			m.now = message.value
		}
		return m, tea.Tick(Refresh, func(t time.Time) tea.Msg { return tick(t) })
	case Measured:
		if !m.paused {
			m.series[message.Target].Add(message.Result)
		}
	}
	return m, nil
}

func last(values []float64, count int) []float64 {
	return values[max(0, len(values)-max(0, count)):]
}

// Spark draws values as a line of blocks. Lost requests are shown as a cross.
func Spark(values []float64, width int) string {
	values = last(values, width)
	top := 0.0
	for _, value := range values {
		if !math.IsNaN(value) {
			top = max(top, value)
		}
	}
	var out strings.Builder
	for _, value := range values {
		switch {
		case math.IsNaN(value):
			out.WriteRune('×')
		case top == 0:
			out.WriteRune('▁')
		default:
			out.WriteRune([]rune("▁▂▃▄▅▆▇█")[min(7, int(value/top*8))])
		}
	}
	return out.String()
}

func fit(text string, width int) string {
	runes := []rune(text)
	if len(runes) > width {
		return string(runes[:max(0, width-1)]) + "…"
	}
	return text + strings.Repeat(" ", width-len(runes))
}

func rate(value float64) string { return health.Bytes(uint64(value)) + "/s" }

func milliseconds(value *float64) string {
	if value == nil {
		return "-"
	}
	return fmt.Sprintf("%.1f ms", *value)
}

// Render draws the screen as text.
func (m Model) Render() string {
	width := max(60, m.width)
	var lines []string
	add := func(line string) { lines = append(lines, line) }
	head := accent.Render("NetScope")
	if m.paused {
		head += bad.Render("  paused")
	}
	mode := "passive: no packets are sent"
	if len(m.targets) > 0 {
		mode = fmt.Sprintf("measuring %d chosen target(s)", len(m.targets))
	}
	if m.demo {
		mode = "sample data"
	}
	add(head + soft.Render("   "+mode))
	add("")
	if m.err != nil {
		add(bad.Render("Cannot read the network state: " + m.err.Error()))
	}
	add(soft.Render(fit("Adapter", 24) + fmt.Sprintf("%14s%14s   %s", "Receiving", "Sending", "Traffic")))
	for number, item := range m.now.Active() {
		name := fmt.Sprintf("Adapter %d", number+1)
		if m.addresses {
			name = item.Name
		}
		now := m.rates[item.Index]
		add(fit(name, 24) + fmt.Sprintf("%14s%14s   ", rate(now.In), rate(now.Out)) + blue.Render(Spark(m.history[item.Index], width-56)))
		if m.addresses {
			for _, prefix := range item.Addresses {
				add(soft.Render("  " + prefix.String()))
			}
		}
	}
	add("")
	list := func(count int, show func(int) string) string {
		seen := []string{}
		for i := range count {
			if text := show(i); !slices.Contains(seen, text) {
				seen = append(seen, text)
			}
		}
		if len(seen) == 0 {
			return "none"
		}
		return strings.Join(seen, ", ")
	}
	add(fit("Gateway", 24) + fit(list(len(m.now.Gateways), func(i int) string {
		if address := m.now.Gateways[i].Address; m.addresses {
			return address.String()
		} else {
			return system.Kind(address)
		}
	}), width-26))
	add(fit("DNS servers", 24) + fit(list(len(m.now.DNSServers), func(i int) string {
		if address := m.now.DNSServers[i]; m.addresses {
			return address.String()
		} else {
			return system.Kind(address)
		}
	}), width-26))
	states := m.now.States()
	add(fit("TCP connections", 24) + fmt.Sprintf("%d established, %d listening, %d closing", states["established"], states["listening"],
		len(m.now.Connections)-states["established"]-states["listening"]-states["syn sent"]))
	if len(m.targets) > 0 {
		add("")
		add(soft.Render(fit("Target", 24) + fmt.Sprintf("%-8s%7s%11s%11s%11s   %s", "Method", "Loss", "Median", "P95", "Jitter", "Round trips")))
		for i, target := range m.targets {
			stats := m.series[i].Stats()
			loss := fmt.Sprintf("%6.1f%%", stats.Loss*100)
			if stats.Loss > 0.02 {
				loss = bad.Render(loss)
			}
			add(fit(target.Name, 24) + fit(target.Method(), 8) + loss + fmt.Sprintf("%11s%11s%11s   ", milliseconds(stats.Median),
				milliseconds(stats.P95), milliseconds(stats.Jitter)) + blue.Render(Spark(m.series[i].History, width-76)))
		}
	}
	for len(lines) < m.height-1 {
		add("")
	}
	lines = lines[:max(1, m.height-1)]
	return strings.Join(append(lines, soft.Render("a addresses   p pause   q quit")), "\n")
}

// View draws the screen.
func (m Model) View() tea.View {
	view := tea.NewView(m.Render())
	view.AltScreen = true
	view.WindowTitle = "NetScope"
	return view
}
