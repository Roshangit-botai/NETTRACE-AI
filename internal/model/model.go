package model

import "time"

type TrafficLog struct {
	ID         int64     `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	Method     string    `json:"method"`
	Host       string    `json:"host"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	DurationMS int64     `json:"duration_ms"`
	BytesIn    int64     `json:"bytes_in"`
	BytesOut   int64     `json:"bytes_out"`
	SourceIP   string    `json:"source_ip"`
	Category   string    `json:"category"`
}

type Alert struct {
	ID        int64     `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Rule      string    `json:"rule"`
	Severity  string    `json:"severity"`
	Message   string    `json:"message"`
	TrafficID int64     `json:"traffic_id"`
}

type Event struct {
	Type    string     `json:"type"`
	Traffic *TrafficLog `json:"traffic,omitempty"`
	Alert   *Alert     `json:"alert,omitempty"`
}

type Summary struct {
	Requests  int64 `json:"requests"`
	Alerts    int64 `json:"alerts"`
	Blocked   int64 `json:"blocked"`
	BytesIn   int64 `json:"bytes_in"`
	BytesOut  int64 `json:"bytes_out"`
}

type HostSummary struct {
	Host     string    `json:"host"`
	Requests int64     `json:"requests"`
	Blocked  int64     `json:"blocked"`
	Bytes    int64     `json:"bytes"`
	LastSeen time.Time `json:"last_seen"`
}

type ConnectionSample struct {
	CapturedAt  time.Time `json:"captured_at"`
	Total       int64     `json:"total"`
	Established int64     `json:"established"`
	TimeWait    int64     `json:"time_wait"`
	Other       int64     `json:"other"`
}
