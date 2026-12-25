// Package dnsdiag asks one name server one question and reports exactly what came back.
package dnsdiag

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Types are the record types that can be asked for.
var Types = map[string]dnsmessage.Type{
	"A": dnsmessage.TypeA, "AAAA": dnsmessage.TypeAAAA, "CNAME": dnsmessage.TypeCNAME, "MX": dnsmessage.TypeMX,
	"NS": dnsmessage.TypeNS, "TXT": dnsmessage.TypeTXT, "SOA": dnsmessage.TypeSOA,
}

// Record is one answer.
type Record struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

// Answer is the response of one server.
type Answer struct {
	Server     string   `json:"server"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Status     string   `json:"status"`
	Transport  string   `json:"transport"`
	Records    []Record `json:"records"`
	DurationMS float64  `json:"duration_ms"`
	// Validated is set when the resolver says that it checked DNSSEC.
	Validated bool `json:"validated"`
}

var statuses = map[dnsmessage.RCode]string{
	dnsmessage.RCodeSuccess: "ok", dnsmessage.RCodeFormatError: "format error", dnsmessage.RCodeServerFailure: "server failure",
	dnsmessage.RCodeNameError: "name does not exist", dnsmessage.RCodeNotImplemented: "not implemented", dnsmessage.RCodeRefused: "refused",
}

// Query sends one question to server over UDP, and again over TCP if the answer was cut off.
func Query(ctx context.Context, server netip.AddrPort, name, kind string, timeout time.Duration) (Answer, error) {
	answer := Answer{Server: server.String(), Name: name, Type: strings.ToUpper(kind), Records: []Record{}}
	question, ok := Types[answer.Type]
	if !ok {
		return answer, fmt.Errorf("unknown record type %q", kind)
	}
	fqdn, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil || strings.Trim(name, ".") == "" {
		return answer, fmt.Errorf("invalid name %q", name)
	}
	var random [2]byte
	_, _ = rand.Read(random[:]) // Never fails.
	id := binary.BigEndian.Uint16(random[:])
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true},
		Questions: []dnsmessage.Question{{Name: fqdn, Type: question, Class: dnsmessage.ClassINET}},
	}
	packet, err := message.Pack()
	if err != nil {
		return answer, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for _, network := range []string{"udp", "tcp"} {
		start := time.Now()
		reply, err := exchange(ctx, network, server, packet, message)
		if err != nil {
			return answer, err
		}
		answer.DurationMS = float64(time.Since(start)) / float64(time.Millisecond)
		answer.Transport = network
		if reply.Truncated && network == "udp" {
			continue
		}
		answer.fill(reply)
		return answer, nil
	}
	return answer, errors.New("the answer was cut off even over TCP")
}

func exchange(ctx context.Context, network string, server netip.AddrPort, packet []byte, sent dnsmessage.Message) (dnsmessage.Message, error) {
	var reply dnsmessage.Message
	connection, err := (&net.Dialer{}).DialContext(ctx, network, server.String())
	if err != nil {
		return reply, err
	}
	defer func() { _ = connection.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	if network == "tcp" {
		packet = append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
	}
	if _, err := connection.Write(packet); err != nil {
		return reply, err
	}
	for {
		buffer := make([]byte, 65535)
		size := 0
		if network == "tcp" {
			var length [2]byte
			if _, err := io.ReadFull(connection, length[:]); err != nil {
				return reply, err
			}
			size, err = io.ReadFull(connection, buffer[:binary.BigEndian.Uint16(length[:])])
		} else {
			size, err = connection.Read(buffer)
		}
		if err != nil {
			return reply, err
		}
		// Packets that do not answer this exact question are ignored.
		err = reply.Unpack(buffer[:size])
		if err == nil && reply.ID == sent.ID && reply.Response && len(reply.Questions) == 1 && same(reply.Questions[0], sent.Questions[0]) {
			return reply, nil
		}
		if network == "tcp" {
			return reply, errors.New("the server sent an invalid answer")
		}
	}
}

func same(a, b dnsmessage.Question) bool {
	return a.Type == b.Type && a.Class == b.Class && strings.EqualFold(a.Name.String(), b.Name.String())
}

func (a *Answer) fill(reply dnsmessage.Message) {
	a.Validated = reply.AuthenticData
	a.Status = statuses[reply.RCode]
	if a.Status == "" {
		a.Status = fmt.Sprintf("error %d", reply.RCode)
	}
	for _, resource := range reply.Answers {
		value := ""
		switch body := resource.Body.(type) {
		case *dnsmessage.AResource:
			value = netip.AddrFrom4(body.A).String()
		case *dnsmessage.AAAAResource:
			value = netip.AddrFrom16(body.AAAA).String()
		case *dnsmessage.CNAMEResource:
			value = body.CNAME.String()
		case *dnsmessage.MXResource:
			value = fmt.Sprintf("%d %s", body.Pref, body.MX)
		case *dnsmessage.NSResource:
			value = body.NS.String()
		case *dnsmessage.TXTResource:
			value = strings.Join(body.TXT, "")
		case *dnsmessage.SOAResource:
			value = fmt.Sprintf("%s %s serial %d", body.NS, body.MBox, body.Serial)
		default:
			continue
		}
		kind := strings.TrimPrefix(resource.Header.Type.String(), "Type")
		a.Records = append(a.Records, Record{Type: kind, Value: value, TTL: resource.Header.TTL})
	}
	if a.Status == "ok" && len(a.Records) == 0 {
		a.Status = "no such record"
	}
}
