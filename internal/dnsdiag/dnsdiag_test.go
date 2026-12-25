package dnsdiag

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeServer answers over UDP and TCP on the same port of the loopback address.
func fakeServer(t *testing.T, reply func(network string, query dnsmessage.Message) []dnsmessage.Message) netip.AddrPort {
	t.Helper()
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", packets.LocalAddr().String())
	if err != nil {
		t.Skip("the TCP port is in use:", err)
	}
	t.Cleanup(func() { _, _ = packets.Close(), listener.Close() })
	pack := func(network string, raw []byte) (out [][]byte) {
		var query dnsmessage.Message
		if query.Unpack(raw) != nil {
			return nil
		}
		for _, message := range reply(network, query) {
			if data, err := message.Pack(); err == nil {
				out = append(out, data)
			}
		}
		return out
	}
	go func() {
		buffer := make([]byte, 1500)
		for {
			size, sender, err := packets.ReadFrom(buffer)
			if err != nil {
				return
			}
			for _, data := range pack("udp", buffer[:size]) {
				_, _ = packets.WriteTo(data, sender)
			}
		}
	}()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			var length [2]byte
			_, _ = io.ReadFull(connection, length[:])
			buffer := make([]byte, binary.BigEndian.Uint16(length[:]))
			_, _ = io.ReadFull(connection, buffer)
			for _, data := range pack("tcp", buffer) {
				_, _ = connection.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...))
			}
			_ = connection.Close()
		}
	}()
	return netip.MustParseAddrPort(packets.LocalAddr().String())
}

func respond(query dnsmessage.Message, code dnsmessage.RCode, bodies ...dnsmessage.ResourceBody) dnsmessage.Message {
	message := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RCode: code}, Questions: query.Questions}
	for _, body := range bodies {
		header := dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}
		message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: body})
	}
	return message
}

func TestQuery(t *testing.T) {
	alias := dnsmessage.MustNewName("alias.example.com.")
	server := fakeServer(t, func(_ string, query dnsmessage.Message) []dnsmessage.Message {
		stale := respond(query, 0, &dnsmessage.AResource{A: [4]byte{203, 0, 113, 66}})
		stale.ID++ // A forged or late packet comes first and must be ignored.
		return []dnsmessage.Message{stale, respond(query, 0, &dnsmessage.CNAMEResource{CNAME: alias}, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})}
	})
	answer, err := Query(t.Context(), server, "example.com", "a", time.Second)
	if err != nil || answer.Status != "ok" || answer.Transport != "udp" || len(answer.Records) != 2 {
		t.Fatalf("got %+v, %v", answer, err)
	}
	if answer.Records[1] != (Record{Type: "A", Value: "192.0.2.1", TTL: 60}) || answer.Records[0].Value != "alias.example.com." {
		t.Errorf("got %+v", answer.Records)
	}
}

func TestTruncatedAnswerIsRepeatedOverTCP(t *testing.T) {
	server := fakeServer(t, func(network string, query dnsmessage.Message) []dnsmessage.Message {
		message := respond(query, 0, &dnsmessage.TXTResource{TXT: []string{"part one, ", "part two"}})
		if network == "udp" {
			message.Truncated, message.Answers = true, nil
		}
		return []dnsmessage.Message{message}
	})
	answer, err := Query(t.Context(), server, "example.com.", "TXT", time.Second)
	if err != nil || answer.Transport != "tcp" || len(answer.Records) != 1 || answer.Records[0].Value != "part one, part two" {
		t.Errorf("got %+v, %v", answer, err)
	}
}

func TestFailures(t *testing.T) {
	code := dnsmessage.RCodeNameError
	server := fakeServer(t, func(_ string, query dnsmessage.Message) []dnsmessage.Message {
		return []dnsmessage.Message{respond(query, code)}
	})
	if answer, err := Query(t.Context(), server, "missing.example", "A", time.Second); err != nil || answer.Status != "name does not exist" {
		t.Errorf("got %+v, %v", answer, err)
	}
	silent := fakeServer(t, func(string, dnsmessage.Message) []dnsmessage.Message { return nil })
	if _, err := Query(t.Context(), silent, "example.com", "A", 100*time.Millisecond); err == nil {
		t.Error("a silent server gave an answer")
	}
	for _, test := range [][2]string{{"example.com", "ANY"}, {"", "A"}, {".", "A"}} {
		if _, err := Query(t.Context(), server, test[0], test[1], time.Second); err == nil {
			t.Errorf("%q was accepted", test)
		}
	}
}
