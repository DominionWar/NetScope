package ui

import (
	"errors"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/DominionWar/NetScope/internal/probe"
	"github.com/DominionWar/NetScope/internal/system"
)

func at(second int64, bytes uint64) system.Snapshot {
	return system.Snapshot{
		Time: time.Unix(second, 0),
		Interfaces: []system.Interface{{Index: 1, Name: "secret0", Up: true, Counters: &system.Counters{BytesIn: bytes},
			Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.4/24")}}},
		Gateways: []system.Gateway{{Interface: 1, Address: netip.MustParseAddr("192.0.2.1")}},
	}
}

func send(model tea.Model, message tea.Msg) tea.Model {
	next, _ := model.Update(message)
	return next
}

func TestViewHidesAddressesUntilAsked(t *testing.T) {
	var model tea.Model = New(nil, []probe.Target{{Name: "example.com", Address: netip.MustParseAddr("192.0.2.9")}}, false)
	model = send(model, tea.WindowSizeMsg{Width: 110, Height: 24})
	model = send(model, snapshot{value: at(10, 0)})
	model = send(model, snapshot{value: at(11, 2048)})
	model = send(model, Measured{Result: probe.Result{RTT: 12 * time.Millisecond}})
	model = send(model, Measured{Result: probe.Result{Error: probe.ErrTimeout}})
	screen := model.(Model).Render()
	for _, want := range []string{"2.0 KiB/s", "12.0 ms", "50.0%", "×", "example IPv4", "example.com", "Adapter 1"} {
		if !strings.Contains(screen, want) {
			t.Errorf("%q is missing from:\n%s", want, screen)
		}
	}
	if strings.Contains(screen, "192.0.2") || strings.Contains(screen, "secret0") {
		t.Error("addresses are visible before the user asks for them")
	}
	model = send(model, tea.KeyPressMsg{Code: 'a', Text: "a"})
	if screen := model.(Model).Render(); !strings.Contains(screen, "192.0.2.1") || !strings.Contains(screen, "secret0") {
		t.Error("addresses are still hidden")
	}
	if got := strings.Count(screen, "\n"); got != 23 {
		t.Errorf("the screen has %d lines", got+1)
	}
}

func TestPauseErrorsAndQuit(t *testing.T) {
	var model tea.Model = New(nil, []probe.Target{{Name: "x"}}, true)
	model = send(model, tea.KeyPressMsg{Code: 'p', Text: "p"})
	model = send(model, Measured{Result: probe.Result{RTT: time.Millisecond}})
	if model.(Model).series[0].Stats().Sent != 0 || !strings.Contains(model.(Model).Render(), "paused") {
		t.Error("pausing does not stop the display")
	}
	model = send(model, snapshot{err: errors.New("no access")})
	if !strings.Contains(model.(Model).Render(), "no access") {
		t.Error("the error is not shown")
	}
	if _, command := model.Update(tea.KeyPressMsg{Code: 'q', Text: "q"}); command == nil {
		t.Error("q does not quit")
	}
	for _, size := range []int{1, 2, 200} {
		send(model, tea.WindowSizeMsg{Width: size, Height: size}).(Model).Render()
	}
}

func TestSpark(t *testing.T) {
	if got := Spark([]float64{9, 0, 4, math.NaN(), 8}, 4); got != "▁▅×█" {
		t.Errorf("got %q", got)
	}
	if got := Spark([]float64{0, 0}, 5); got != "▁▁" {
		t.Errorf("got %q", got)
	}
	if got := Spark(nil, 5) + Spark([]float64{1}, 0); got != "" {
		t.Errorf("got %q", got)
	}
}
