package detection

import (
	"strings"
	"sync"
	"time"

	"nettrace-ai/internal/model"
)

const observationWindow = time.Minute
const alertCooldown = time.Minute

type Detector struct {
	mu        sync.Mutex
	windows   map[string][]time.Time
	lastAlert map[string]time.Time
}

func New() *Detector {
	return &Detector{
		windows:   make(map[string][]time.Time),
		lastAlert: make(map[string]time.Time),
	}
}

func (d *Detector) Observe(entry model.TrafficLog) []model.Alert {
	now := time.Now().UTC()
	rule := ""
	severity := "warning"
	message := ""

	switch {
	case entry.Category == "blocked":
		rule = "repeated_blocked_destination"
		message = "Several requests to destinations outside the configured host allowlist were blocked."
	case entry.Status >= 500:
		rule = "upstream_error_burst"
		message = "Several upstream requests to this host returned server errors."
	default:
		return nil
	}

	hostKey := strings.ToLower(entry.Host)
	if entry.Category == "blocked" {
		hostKey = "all"
	}
	key := rule + ":" + hostKey
	d.mu.Lock()
	defer d.mu.Unlock()

	cutoff := now.Add(-observationWindow)
	window := d.windows[key][:0]
	for _, timestamp := range d.windows[key] {
		if timestamp.After(cutoff) {
			window = append(window, timestamp)
		}
	}
	window = append(window, now)
	d.windows[key] = window

	threshold := 5
	if entry.Category == "blocked" {
		threshold = 3
		severity = "notice"
	}
	if len(window) < threshold {
		return nil
	}
	if last := d.lastAlert[key]; now.Sub(last) < alertCooldown {
		return nil
	}
	d.lastAlert[key] = now

	return []model.Alert{{
		Rule:     rule,
		Severity: severity,
		Message:  message,
		TrafficID: entry.ID,
	}}
}
