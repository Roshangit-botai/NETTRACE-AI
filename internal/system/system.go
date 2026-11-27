package system

import (
	"context"
	"net"
	"sort"
	"strings"
)

type Device struct {
	IP  string `json:"ip"`
	MAC string `json:"mac"`
}

type Connection struct {
	LocalAddress  string `json:"local_address"`
	RemoteAddress string `json:"remote_address"`
	State         string `json:"state"`
}

func parseNeighbors(output string) []Device {
	seen := make(map[string]struct{})
	devices := make([]Device, 0)
	for _, line := range strings.Split(output, "\n") {
		var ip, mac string
		for _, field := range strings.Fields(line) {
			value := strings.Trim(field, "()[],:")
			if parsed := net.ParseIP(value); parsed != nil {
				ip = parsed.String()
			}
			if parsed, err := net.ParseMAC(value); err == nil {
				mac = strings.ToLower(parsed.String())
			}
		}
		if ip == "" || mac == "" {
			continue
		}
		key := ip + "|" + mac
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		devices = append(devices, Device{IP: ip, MAC: mac})
	}
	sort.Slice(devices, func(i, j int) bool {
		return devices[i].IP < devices[j].IP
	})
	return devices
}

func parseConnections(output string) []Connection {
	connections := make([]Connection, 0)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.EqualFold(fields[0], "TCP") {
			continue
		}
		state := fields[3]
		if strings.EqualFold(state, "LISTENING") {
			continue
		}
		connections = append(connections, Connection{
			LocalAddress:  fields[1],
			RemoteAddress: fields[2],
			State:         state,
		})
	}
	sort.Slice(connections, func(i, j int) bool {
		if connections[i].RemoteAddress == connections[j].RemoteAddress {
			return connections[i].State < connections[j].State
		}
		return connections[i].RemoteAddress < connections[j].RemoteAddress
	})
	return connections
}

func ListDevices(ctx context.Context) ([]Device, error) {
	return listDevices(ctx)
}

func ListConnections(ctx context.Context) ([]Connection, error) {
	return listConnections(ctx)
}
