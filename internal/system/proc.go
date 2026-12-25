package system

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// Parsers for the Linux /proc files. They are plain functions, so every platform can test them.

// ParseNetDev reads /proc/net/dev and returns counters by interface name.
func ParseNetDev(text string) (map[string]Counters, error) {
	result := map[string]Counters{}
	for _, line := range strings.Split(text, "\n") {
		name, rest, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 16 {
			return nil, errors.New("unexpected format of /proc/net/dev")
		}
		var values [16]uint64
		for i := range values {
			value, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return nil, errors.New("unexpected number in /proc/net/dev")
			}
			values[i] = value
		}
		result[strings.TrimSpace(name)] = Counters{
			BytesIn: values[0], PacketsIn: values[1], BytesOut: values[8], PacketsOut: values[9],
			Errors: values[2] + values[10], Dropped: values[3] + values[11],
		}
	}
	return result, nil
}

// Route is a default route from /proc, with the interface as a name.
type Route struct {
	Interface string
	Address   netip.Addr
}

// ParseRoute4 returns the default gateways in /proc/net/route.
func ParseRoute4(text string) []Route {
	var routes []Route
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		if address, ok := kernelAddress(fields[2]); ok && !address.IsUnspecified() {
			routes = append(routes, Route{fields[0], address})
		}
	}
	return routes
}

// ParseRoute6 returns the default gateways in /proc/net/ipv6_route, where addresses are plain hexadecimal.
func ParseRoute6(text string) []Route {
	var routes []Route
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || strings.Trim(fields[0], "0") != "" || fields[1] != "00" {
			continue
		}
		raw, err := hex.DecodeString(fields[4])
		if address, ok := netip.AddrFromSlice(raw); err == nil && ok && !address.IsUnspecified() {
			routes = append(routes, Route{fields[9], address})
		}
	}
	return routes
}

// ParseResolvConf returns the name servers in /etc/resolv.conf.
func ParseResolvConf(text string) []netip.Addr {
	var servers []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "nameserver" {
			if address, err := netip.ParseAddr(fields[1]); err == nil {
				servers = append(servers, address)
			}
		}
	}
	return servers
}

// tcpStates are the kernel's numbers 1 to 12.
var tcpStates = [...]string{"unknown", "established", "syn sent", "syn received", "fin wait 1", "fin wait 2", "time wait", "closed",
	"close wait", "last ack", "listening", "closing", "syn received"}

// ParseTCP reads /proc/net/tcp or /proc/net/tcp6.
func ParseTCP(text string) []Connection {
	var connections []Connection
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.HasSuffix(fields[0], ":") {
			continue
		}
		local, ok1 := kernelEndpoint(fields[1])
		remote, ok2 := kernelEndpoint(fields[2])
		state, err := strconv.ParseUint(fields[3], 16, 8)
		if !ok1 || !ok2 || err != nil {
			continue
		}
		if state >= uint64(len(tcpStates)) {
			state = 0
		}
		connections = append(connections, Connection{State: tcpStates[state], Local: local, Remote: remote})
	}
	return connections
}

func kernelEndpoint(text string) (netip.AddrPort, bool) {
	host, port, _ := strings.Cut(text, ":")
	address, ok := kernelAddress(host)
	number, err := strconv.ParseUint(port, 16, 16)
	return netip.AddrPortFrom(address, uint16(number)), ok && err == nil
}

// kernelAddress decodes an address that the kernel prints as 32-bit words in little-endian order.
func kernelAddress(text string) (netip.Addr, bool) {
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 4 && len(raw) != 16 {
		return netip.Addr{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		binary.BigEndian.PutUint32(raw[i:], binary.LittleEndian.Uint32(raw[i:]))
	}
	address, ok := netip.AddrFromSlice(raw)
	return address.Unmap(), ok
}
