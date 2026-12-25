package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func call(t *testing.T, args ...string) (int, string, error) {
	t.Helper()
	var out bytes.Buffer
	code, err := run(t.Context(), args, &out)
	return code, out.String(), err
}

func TestActiveCommandsNeedATarget(t *testing.T) {
	for _, args := range [][]string{
		{"ping"}, {"ping", "192.0.2.0/24"}, {"ping", "--interval", "1ms", "127.0.0.1"}, {"ping", "--count", "99999", "127.0.0.1"},
		{"ping", "-4", "-6", "127.0.0.1"}, {"ping", "--timeout", "1h", "127.0.0.1"}, {"ping", "a", "b", "c", "d", "e", "f", "g", "h", "i"},
		{"dns"}, {"dns", "example.com", "--server", "not-an-address"}, {"report", "--format", "pdf"}, {"scan"},
	} {
		if code, _, err := call(t, args...); code != failed || err == nil {
			t.Errorf("%q: code %d, error %v", args, code, err)
		}
	}
}

func TestPing(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	code, text, err := call(t, "ping", address, "--count", "2", "--interval", "200ms", "--json")
	var result []struct {
		Stats struct{ Sent, Received int }
	}
	if code != good || err != nil || json.Unmarshal([]byte(text), &result) != nil || result[0].Stats.Received != 2 {
		t.Errorf("code %d, error %v, output %s", code, err, text)
	}
	_ = listener.Close()
	if code, text, _ := call(t, "ping", "--count", "1", address); code != unhealthy || !strings.Contains(text, "100.0%") {
		t.Errorf("a closed port gave code %d: %s", code, text)
	}
}

func TestReportFileIsNewAndPassive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.html")
	if code, _, err := call(t, "report", "--format", "html", "--out", path); code == failed || err != nil {
		t.Fatalf("code %d, error %v", code, err)
	}
	page, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(page, []byte("Addresses and names are left out")) || bytes.Contains(page, []byte("Round trips")) {
		t.Errorf("unexpected report (%v)", err)
	}
	if code, _, err := call(t, "report", "--out", path); code != failed || err == nil {
		t.Error("an existing file was replaced")
	}
}

func TestStatusAndConnections(t *testing.T) {
	for _, args := range [][]string{{}, {"help"}, {"version"}, {"status"}, {"connections"}, {"connections", "--json"}} {
		if code, text, err := call(t, args...); code == failed && err != nil || text == "" && args[0] != "connections" {
			t.Errorf("%q: code %d, error %v", args, code, err)
		}
	}
	if got := printable("a\x1b[31mb"); got != "a·[31mb" {
		t.Errorf("got %q", got)
	}
}
