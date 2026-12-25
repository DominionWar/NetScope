//go:build !linux && !windows

package system

import (
	"errors"
	"net"
	"os"
)

var errUnsupported = errors.New("not available on this operating system yet")

func readCounters([]net.Interface) (map[int]Counters, error) { return nil, errUnsupported }

func readConfig() (config, error) {
	text, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return config{}, err
	}
	return config{servers: ParseResolvConf(string(text))}, errors.New("the gateway is not available on this operating system yet")
}

func readConnections() ([]Connection, error) { return nil, errUnsupported }
