//go:build pcap

package capture

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func availableInterfaces() ([]Interface, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return nil, fmt.Errorf("list Npcap/libpcap interfaces: %w", err)
	}
	interfaces := make([]Interface, 0, len(devices))
	for _, device := range devices {
		interfaces = append(interfaces, Interface{Name: device.Name, Description: device.Description})
	}
	return interfaces, nil
}

func resolveCaptureInterface(interfaceName string) (string, error) {
	if interfaceName == "" {
		return "", errors.New("set PACKET_CAPTURE_INTERFACE to an Npcap/libpcap interface and restart NetTrace")
	}

	interfaces, err := availableInterfaces()
	if err != nil {
		return "", err
	}
	for _, device := range interfaces {
		if device.Name == interfaceName || device.Description == interfaceName {
			return device.Name, nil
		}
	}
	available := make([]string, 0, len(interfaces))
	for _, device := range interfaces {
		label := device.Name
		if device.Description != "" {
			label += " (" + device.Description + ")"
		}
		available = append(available, label)
	}
	return "", fmt.Errorf("Npcap/libpcap interface %q was not found; available interfaces: %s", interfaceName, strings.Join(available, ", "))
}

func openCapture(interfaceName string, monitor *Monitor) (func(), func(), error) {
	selected, err := resolveCaptureInterface(interfaceName)
	if err != nil {
		return nil, nil, err
	}

	handle, err := pcap.OpenLive(selected, 256, false, time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("open Npcap/libpcap interface %q: %w", selected, err)
	}

	stopRequested := make(chan struct{})
	done := make(chan struct{})
	var closeOnce sync.Once
	var startOnce sync.Once
	closeHandle := func() {
		closeOnce.Do(handle.Close)
	}
	start := func() {
		startOnce.Do(func() {
			go func() {
				defer close(done)
				defer closeHandle()
				for {
					data, info, err := handle.ReadPacketData()
					if err != nil {
						if err == pcap.NextErrorTimeoutExpired {
							continue
						}
						select {
						case <-stopRequested:
							return
						default:
							monitor.fail(err)
							return
						}
					}

					packet := gopacket.NewPacket(data, handle.LinkType(), gopacket.DecodeOptions{
						Lazy:   true,
						NoCopy: true,
					})
					protocol := "Other"
					switch {
					case packet.Layer(layers.LayerTypeDNS) != nil:
						protocol = "DNS"
					case packet.Layer(layers.LayerTypeTCP) != nil:
						protocol = "TCP"
					case packet.Layer(layers.LayerTypeUDP) != nil:
						protocol = "UDP"
					}
					monitor.record(protocol, info.Length)
				}
			}()
		})
	}
	stop := func() {
		close(stopRequested)
		closeHandle()
		<-done
	}
	return start, stop, nil
}
