package capture

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

type Interface struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type Snapshot struct {
	Enabled   bool              `json:"enabled"`
	Interface string            `json:"interface,omitempty"`
	StartedAt string            `json:"started_at,omitempty"`
	Packets   uint64            `json:"packets"`
	Bytes     uint64            `json:"bytes"`
	Protocols map[string]uint64 `json:"protocols"`
	Error     string            `json:"error,omitempty"`
}

type Monitor struct {
	mu          sync.RWMutex
	lifecycleMu sync.Mutex
	snapshot    Snapshot
	stopCapture func()
}

func New(interfaceName string) (*Monitor, error) {
	monitor := newMonitor(interfaceName, false)
	if interfaceName != "" {
		if err := monitor.Start(); err != nil {
			return nil, err
		}
	}
	return monitor, nil
}

func AvailableInterfaces() ([]Interface, error) {
	return availableInterfaces()
}

func newMonitor(interfaceName string, enabled bool) *Monitor {
	return &Monitor{
		snapshot: Snapshot{
			Enabled:   enabled,
			Interface: interfaceName,
			Protocols: map[string]uint64{
				"TCP":   0,
				"UDP":   0,
				"DNS":   0,
				"Other": 0,
			},
		},
	}
}

func (m *Monitor) SelectInterface(interfaceName string) error {
	interfaceName = strings.TrimSpace(interfaceName)
	if interfaceName == "" {
		return errors.New("capture interface is required")
	}

	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.RLock()
	enabled := m.snapshot.Enabled
	m.mu.RUnlock()
	if enabled {
		return errors.New("stop capture before changing interfaces")
	}

	selected, err := resolveCaptureInterface(interfaceName)
	if err != nil {
		m.fail(err)
		return err
	}
	m.mu.Lock()
	m.snapshot.Interface = selected
	m.snapshot.Error = ""
	m.mu.Unlock()
	return nil
}

func (m *Monitor) Start() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	if m.snapshot.Enabled {
		m.mu.Unlock()
		return nil
	}
	stopPrevious := m.stopCapture
	m.stopCapture = nil
	interfaceName := m.snapshot.Interface
	m.mu.Unlock()

	if stopPrevious != nil {
		stopPrevious()
	}

	start, stop, err := openCapture(interfaceName, m)
	if err != nil {
		m.fail(err)
		return err
	}

	m.mu.Lock()
	m.snapshot.Enabled = true
	m.snapshot.StartedAt = time.Now().UTC().Format(time.RFC3339)
	m.snapshot.Error = ""
	m.stopCapture = stop
	m.mu.Unlock()

	start()
	return nil
}

func (m *Monitor) Stop() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	stop := m.stopCapture
	m.stopCapture = nil
	m.mu.Unlock()

	if stop != nil {
		stop()
	}
	m.mu.Lock()
	m.snapshot.Enabled = false
	m.mu.Unlock()
	return nil
}

func (m *Monitor) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()

	snapshot := m.snapshot
	snapshot.Protocols = make(map[string]uint64, len(m.snapshot.Protocols))
	for protocol, count := range m.snapshot.Protocols {
		snapshot.Protocols[protocol] = count
	}
	return snapshot
}

func (m *Monitor) record(protocol string, bytes int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snapshot.Packets++
	if bytes > 0 {
		m.snapshot.Bytes += uint64(bytes)
	}
	m.snapshot.Protocols[protocol]++
}

func (m *Monitor) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snapshot.Enabled = false
	m.snapshot.Error = err.Error()
}

func captureDisabledError(interfaceName string) error {
	if interfaceName == "" {
		return fmt.Errorf("packet capture is unavailable: build with -tags pcap and set PACKET_CAPTURE_INTERFACE before starting NetTrace")
	}
	return fmt.Errorf("packet capture is unavailable for interface %q: build with -tags pcap and set PACKET_CAPTURE_INTERFACE before starting NetTrace", interfaceName)
}
