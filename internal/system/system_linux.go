package system

import (
	"net"
	"os"
)

func readCounters(list []net.Interface) (map[int]Counters, error) {
	text, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	byName, err := ParseNetDev(string(text))
	result := map[int]Counters{}
	for _, item := range list {
		if counters, ok := byName[item.Name]; ok {
			result[item.Index] = counters
		}
	}
	return result, err
}

func readConfig() (config, error) {
	text, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return config{}, err
	}
	routes := ParseRoute4(string(text))
	if text, err := os.ReadFile("/proc/net/ipv6_route"); err == nil { // Missing when IPv6 is disabled.
		routes = append(routes, ParseRoute6(string(text))...)
	}
	var result config
	for _, route := range routes {
		if item, err := net.InterfaceByName(route.Interface); err == nil {
			result.gateways = append(result.gateways, Gateway{Interface: item.Index, Address: route.Address})
		}
	}
	text, err = os.ReadFile("/etc/resolv.conf")
	result.servers = ParseResolvConf(string(text))
	return result, err
}

func readConnections() ([]Connection, error) {
	text, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return nil, err
	}
	connections := ParseTCP(string(text))
	if text, err := os.ReadFile("/proc/net/tcp6"); err == nil {
		connections = append(connections, ParseTCP(string(text))...)
	}
	return connections, nil
}
