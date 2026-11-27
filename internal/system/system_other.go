//go:build !windows

package system

import (
	"context"
	"errors"
)

func listDevices(context.Context) ([]Device, error) {
	return nil, errors.New("device inventory is currently supported on Windows only")
}

func listConnections(context.Context) ([]Connection, error) {
	return nil, errors.New("TCP connection inventory is currently supported on Windows only")
}
