//go:build windows

package system

import (
	"context"
	"fmt"
	"os/exec"
)

func listDevices(ctx context.Context) ([]Device, error) {
	output, err := exec.CommandContext(ctx, "arp", "-a").Output()
	if err != nil {
		return nil, fmt.Errorf("read Windows neighbor table: %w", err)
	}
	return parseNeighbors(string(output)), nil
}

func listConnections(ctx context.Context) ([]Connection, error) {
	output, err := exec.CommandContext(ctx, "netstat", "-ano", "-p", "tcp").Output()
	if err != nil {
		return nil, fmt.Errorf("read active TCP connections: %w", err)
	}
	return parseConnections(string(output)), nil
}
