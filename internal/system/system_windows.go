package system

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

var extendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

func readCounters(list []net.Interface) (map[int]Counters, error) {
	result := map[int]Counters{}
	var first error
	for _, item := range list {
		row := windows.MibIfRow2{InterfaceIndex: uint32(item.Index)}
		if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row); err != nil {
			first = errors.Join(first, fmt.Errorf("adapter %d: %w", item.Index, err))
			continue
		}
		result[item.Index] = Counters{
			BytesIn: row.InOctets, BytesOut: row.OutOctets,
			PacketsIn: row.InUcastPkts + row.InNUcastPkts, PacketsOut: row.OutUcastPkts + row.OutNUcastPkts,
			Errors: row.InErrors + row.OutErrors, Dropped: row.InDiscards + row.OutDiscards,
		}
	}
	return result, first
}

func readConfig() (config, error) {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
	size := uint32(16 << 10)
	var buffer []uint64 // Aligned for the structures that Windows writes into it.
	for {
		buffer = make([]uint64, size/8+1)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0])), &size)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || size > 16<<20 {
			return config{}, err
		}
	}
	result := config{addresses: map[int][]netip.Prefix{}}
	for adapter := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0])); adapter != nil; adapter = adapter.Next {
		if adapter.OperStatus != windows.IfOperStatusUp {
			continue
		}
		index := int(adapter.IfIndex)
		if index == 0 {
			index = int(adapter.Ipv6IfIndex)
		}
		for entry := adapter.FirstUnicastAddress; entry != nil; entry = entry.Next {
			if address, ok := netip.AddrFromSlice(entry.Address.IP()); ok {
				prefix := netip.PrefixFrom(address.Unmap(), int(entry.OnLinkPrefixLength))
				result.addresses[index] = append(result.addresses[index], prefix)
			}
		}
		for entry := adapter.FirstGatewayAddress; entry != nil; entry = entry.Next {
			if address, ok := netip.AddrFromSlice(entry.Address.IP()); ok {
				result.gateways = append(result.gateways, Gateway{Interface: index, Address: address.Unmap()})
			}
		}
		for entry := adapter.FirstDnsServerAddress; entry != nil; entry = entry.Next {
			address, ok := netip.AddrFromSlice(entry.Address.IP())
			// Windows lists these obsolete site-local addresses when no IPv6 server is configured.
			if ok && !siteLocal.Contains(address) && !slices.Contains(result.servers, address.Unmap()) {
				result.servers = append(result.servers, address.Unmap())
			}
		}
	}
	return result, nil
}

var siteLocal = netip.MustParsePrefix("fec0::/10")

// windowsStates are the values of MIB_TCP_STATE.
var windowsStates = [...]string{"unknown", "closed", "listening", "syn sent", "syn received", "established", "fin wait 1", "fin wait 2",
	"close wait", "closing", "last ack", "time wait", "closing"}

func readConnections() ([]Connection, error) {
	table4, err := tcpTable(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	connections := parseTable4(table4)
	if table6, err := tcpTable(windows.AF_INET6); err == nil {
		connections = append(connections, parseTable6(table6)...)
	}
	return connections, nil
}

func tcpTable(family uintptr) ([]byte, error) {
	const ownerPidAll = 5
	size := uint32(32 << 10)
	for range 8 { // The table can grow between two calls.
		buffer := make([]byte, size)
		code, _, _ := extendedTCPTable.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)), 0, family, ownerPidAll, 0)
		switch windows.Errno(code) {
		case windows.ERROR_SUCCESS:
			return buffer, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 4 << 10
		default:
			return nil, windows.Errno(code)
		}
	}
	return nil, errors.New("the connection table keeps growing")
}

func rows(table []byte, size int) [][]byte {
	if len(table) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(table))
	var result [][]byte
	for i := range count {
		start := 4 + i*size
		if start+size > len(table) {
			break
		}
		result = append(result, table[start:start+size])
	}
	return result
}

func state(value uint32) string {
	if int(value) < len(windowsStates) {
		return windowsStates[value]
	}
	return "unknown"
}

// Ports are stored in network byte order in the first two bytes of a 32-bit field.
func parseTable4(table []byte) []Connection {
	var result []Connection
	for _, row := range rows(table, 24) {
		result = append(result, Connection{
			State:  state(binary.LittleEndian.Uint32(row)),
			Local:  netip.AddrPortFrom(netip.AddrFrom4([4]byte(row[4:8])), binary.BigEndian.Uint16(row[8:])),
			Remote: netip.AddrPortFrom(netip.AddrFrom4([4]byte(row[12:16])), binary.BigEndian.Uint16(row[16:])),
		})
	}
	return result
}

func parseTable6(table []byte) []Connection {
	var result []Connection
	for _, row := range rows(table, 56) {
		result = append(result, Connection{
			State:  state(binary.LittleEndian.Uint32(row[48:])),
			Local:  netip.AddrPortFrom(netip.AddrFrom16([16]byte(row[0:16])).Unmap(), binary.BigEndian.Uint16(row[20:])),
			Remote: netip.AddrPortFrom(netip.AddrFrom16([16]byte(row[24:40])).Unmap(), binary.BigEndian.Uint16(row[44:])),
		})
	}
	return result
}
