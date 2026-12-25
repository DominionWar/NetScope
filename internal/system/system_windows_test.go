package system

import (
	"encoding/binary"
	"testing"
)

func TestParseWindowsTables(t *testing.T) {
	table := make([]byte, 4+24)
	binary.LittleEndian.PutUint32(table, 5) // More rows than the buffer holds.
	binary.LittleEndian.PutUint32(table[4:], 5)
	copy(table[8:], []byte{192, 0, 2, 7, 0x1f, 0x90, 0, 0, 198, 51, 100, 9, 0x01, 0xbb})
	got := parseTable4(table)
	if len(got) != 1 || got[0].State != "established" || got[0].Local.String() != "192.0.2.7:8080" || got[0].Remote.String() != "198.51.100.9:443" {
		t.Errorf("got %+v", got)
	}
	six := make([]byte, 4+56)
	six[0] = 1
	six[4+15], six[4+20], six[4+21], six[4+48] = 1, 0x1f, 0x90, 2
	if got := parseTable6(six); len(got) != 1 || got[0].Local.String() != "[::1]:8080" || got[0].State != "listening" {
		t.Errorf("got %+v", got)
	}
	if parseTable4(nil) != nil || state(99) != "unknown" {
		t.Error("short tables and new states must be handled")
	}
}
