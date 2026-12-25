//go:build !windows

package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var sequence atomic.Uint32

// echo uses a datagram ICMP socket, which needs no root rights on macOS and on Linux systems that allow it.
func echo(ctx context.Context, address netip.Addr, timeout time.Duration) (time.Duration, error) {
	network, listen, request, answer, protocol := "udp4", "0.0.0.0", icmp.Type(ipv4.ICMPTypeEcho), icmp.Type(ipv4.ICMPTypeEchoReply), 1
	if address.Is6() {
		network, listen, request, answer, protocol = "udp6", "::", ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply, 58
	}
	connection, err := icmp.ListenPacket(network, listen)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return 0, errors.New("this system does not allow ICMP without root; measure a TCP port instead, for example host:443")
		}
		return 0, err
	}
	defer connection.Close()
	number := int(sequence.Add(1) & 0xffff)
	message := icmp.Message{Type: request, Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: number, Data: []byte("NetScope latency measurement")}}
	packet, err := message.Marshal(nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	deadline := start.Add(timeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	if err := connection.SetDeadline(deadline); err != nil {
		return 0, err
	}
	if _, err := connection.WriteTo(packet, &net.UDPAddr{IP: address.AsSlice(), Zone: address.Zone()}); err != nil {
		return 0, fmt.Errorf("echo request failed: %w", err)
	}
	buffer := make([]byte, 1500)
	for {
		size, _, err := connection.ReadFrom(buffer)
		elapsed := time.Since(start)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return 0, ErrTimeout
			}
			return 0, err
		}
		reply, err := icmp.ParseMessage(protocol, buffer[:size])
		if err != nil {
			continue
		}
		// The kernel chooses the identifier of datagram sockets, so only the sequence number is compared.
		if body, ok := reply.Body.(*icmp.Echo); ok && reply.Type == answer && body.Seq == number {
			return elapsed, nil
		}
	}
}
