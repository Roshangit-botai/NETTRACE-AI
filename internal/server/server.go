package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"nettrace-ai/internal/capture"
	"nettrace-ai/internal/events"
	"nettrace-ai/internal/explain"
	"nettrace-ai/internal/localnet"
	"nettrace-ai/internal/model"
	"nettrace-ai/internal/store"
	"nettrace-ai/internal/system"
	"nettrace-ai/public"
)

type Handler struct {
	capture           *capture.Monitor
	store             *store.Store
	hub               *events.Hub
	allowedHostCount  int
	inventoryMu       sync.RWMutex
	hostInventory     *hostInventoryPayload
	hostInventoryAt   time.Time
	historyMu         sync.Mutex
	lastHistorySample time.Time
}

type hostInventoryPayload struct {
	Devices     []system.Device     `json:"devices"`
	Connections []system.Connection `json:"connections"`
}

type statusResponse struct {
	Summary          model.Summary       `json:"summary"`
	Capture          capture.Snapshot    `json:"capture"`
	Devices          []system.Device     `json:"devices"`
	DeviceError      string              `json:"device_error,omitempty"`
	Connections      []system.Connection `json:"connections"`
	ConnectionError  string              `json:"connection_error,omitempty"`
	HistoryError     string              `json:"history_error,omitempty"`
	InventorySource  string              `json:"inventory_source"`
	ProxyEnabled     bool                `json:"proxy_enabled"`
	AllowedHostCount int                 `json:"allowed_host_count"`
}

func NewHandler(monitor *capture.Monitor, database *store.Store, hub *events.Hub, allowedHostCount int) http.Handler {
	handler := &Handler{
		capture:          monitor,
		store:            database,
		hub:              hub,
		allowedHostCount: allowedHostCount,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", handler.health)
	mux.HandleFunc("/api/status", handler.status)
	mux.HandleFunc("/api/capture", handler.captureControl)
	mux.HandleFunc("/api/capture/interfaces", handler.captureInterfaces)
	mux.HandleFunc("/api/host-inventory", handler.hostInventoryUpdate)
	mux.HandleFunc("/api/logs", handler.logs)
	mux.HandleFunc("/api/alerts", handler.alerts)
	mux.HandleFunc("/api/explain/", handler.explanation)
	mux.HandleFunc("/api/explain-alert/", handler.alertExplanation)
	mux.HandleFunc("/api/hosts/summary", handler.hostSummaries)
	mux.HandleFunc("/api/connections/history", handler.connectionHistory)
	mux.HandleFunc("/api/settings/retention", handler.retention)
	mux.HandleFunc("/api/live", handler.live)
	mux.Handle("/", public.Handler())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !localnet.IsLoopbackHost(r.Host) {
			http.Error(w, "NetTrace API is available only through loopback", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	response := statusResponse{
		Capture:          h.capture.Snapshot(),
		Devices:          []system.Device{},
		Connections:      []system.Connection{},
		InventorySource:  runtime.GOOS,
		ProxyEnabled:     h.allowedHostCount > 0,
		AllowedHostCount: h.allowedHostCount,
	}
	summary, err := h.store.Summary(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	response.Summary = summary

	devices, err := system.ListDevices(ctx)
	if err != nil {
		response.DeviceError = err.Error()
	} else {
		response.Devices = devices
	}
	connections, err := system.ListConnections(ctx)
	if err != nil {
		response.ConnectionError = err.Error()
	} else {
		response.Connections = connections
	}
	h.inventoryMu.RLock()
	if h.hostInventory != nil && time.Since(h.hostInventoryAt) <= 15*time.Second {
		response.Devices = h.hostInventory.Devices
		response.Connections = h.hostInventory.Connections
		response.DeviceError = ""
		response.ConnectionError = ""
		response.InventorySource = "windows_host"
	}
	h.inventoryMu.RUnlock()
	if response.ConnectionError == "" {
		if err := h.recordConnectionSample(ctx, response.Connections); err != nil {
			response.HistoryError = err.Error()
		}
	}
	writeJSON(w, http.StatusOK, response)
}

func (h *Handler) captureInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	interfaces, err := capture.AvailableInterfaces()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": interfaces})
}

func (h *Handler) captureControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Enabled   *bool   `json:"enabled"`
		Interface *string `json:"interface"`
	}
	if err := decoder.Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid capture control JSON"))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, errors.New("capture control must contain one JSON object"))
		return
	}
	if request.Enabled == nil {
		writeError(w, http.StatusBadRequest, errors.New("capture control requires an enabled boolean"))
		return
	}
	if request.Interface != nil {
		if err := h.capture.SelectInterface(*request.Interface); err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}
	}

	var err error
	if *request.Enabled {
		err = h.capture.Start()
	} else {
		err = h.capture.Stop()
	}
	if err != nil {
		writeError(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, h.capture.Snapshot())
}

func (h *Handler) hostInventoryUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var inventory hostInventoryPayload
	if err := decoder.Decode(&inventory); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid host inventory JSON"))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, errors.New("host inventory must contain one JSON object"))
		return
	}
	if len(inventory.Devices) > 2048 || len(inventory.Connections) > 10000 {
		writeError(w, http.StatusBadRequest, errors.New("host inventory exceeds item limits"))
		return
	}
	for _, device := range inventory.Devices {
		if net.ParseIP(device.IP) == nil {
			writeError(w, http.StatusBadRequest, errors.New("host inventory contains an invalid device IP"))
			return
		}
		if _, err := net.ParseMAC(device.MAC); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("host inventory contains an invalid device MAC"))
			return
		}
	}
	for _, connection := range inventory.Connections {
		if len(connection.LocalAddress) > 256 || len(connection.RemoteAddress) > 256 ||
			len(connection.State) > 64 || connection.LocalAddress == "" || connection.RemoteAddress == "" {
			writeError(w, http.StatusBadRequest, errors.New("host inventory contains an invalid TCP connection"))
			return
		}
	}
	h.inventoryMu.Lock()
	h.hostInventory = &inventory
	h.hostInventoryAt = time.Now()
	h.inventoryMu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) logs(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/logs" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		limit, offset, err := pagination(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		filter, err := parseLogFilter(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		items, err := h.store.ListLogsFiltered(ctx, limit, offset, filter)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items, "limit": limit, "offset": offset})
	case http.MethodDelete:
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := h.store.DeleteLogs(ctx); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		h.hub.Publish(model.Event{Type: "logs_cleared"})
		w.WriteHeader(http.StatusNoContent)
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodDelete)
	}
}

func (h *Handler) alerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	limit, offset, err := pagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	items, err := h.store.ListAlerts(ctx, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "limit": limit, "offset": offset})
}

func (h *Handler) alertExplanation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	id, err := parseResourceID(r.URL.Path, "/api/explain-alert/")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	alert, err := h.store.GetAlert(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, errors.New("alert not found"))
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"alert_id":    id,
		"explanation": explain.Alert(alert),
	})
}

func (h *Handler) hostSummaries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	items, err := h.store.HostSummaries(ctx, time.Now().UTC().Add(-24*time.Hour), 10)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "window": "24h"})
}

func (h *Handler) connectionHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	limit := 1440
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > limit {
			writeError(w, http.StatusBadRequest, errors.New("connection history limit must be between 1 and 1440"))
			return
		}
		limit = parsed
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	items, err := h.store.ListConnectionHistory(ctx, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "limit": limit})
}

func (h *Handler) retention(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		days, err := h.store.RetentionDays(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"days": days})
	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var request struct {
			Days *int `json:"days"`
		}
		if err := decoder.Decode(&request); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid retention settings JSON"))
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, errors.New("retention settings must contain one JSON object"))
			return
		}
		if request.Days == nil {
			writeError(w, http.StatusBadRequest, errors.New("retention settings require days"))
			return
		}
		switch *request.Days {
		case 0, 7, 30, 90:
		default:
			writeError(w, http.StatusBadRequest, errors.New("retention days must be 0, 7, 30, or 90"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := h.store.SetRetentionDays(ctx, *request.Days, time.Now().UTC()); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"days": *request.Days})
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPut)
	}
}

func (h *Handler) explanation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	idText := strings.TrimPrefix(r.URL.Path, "/api/explain/")
	id, err := strconv.ParseInt(idText, 10, 64)
	if err != nil || id < 1 {
		writeError(w, http.StatusBadRequest, errors.New("invalid traffic log ID"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	entry, err := h.store.GetLog(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, errors.New("traffic log not found"))
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"traffic_id":  id,
		"explanation": explain.Traffic(entry),
	})
}

func (h *Handler) live(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	upgrader := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			origin := r.Header.Get("Origin")
			if origin == "" {
				return false
			}
			parsed, err := url.Parse(origin)
			return err == nil && parsed.Host == r.Host &&
				(parsed.Scheme == "http" || parsed.Scheme == "https")
		},
	}
	connection, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer connection.Close()

	connection.SetReadLimit(512)
	if err := connection.SetReadDeadline(time.Now().Add(60 * time.Second)); err != nil {
		return
	}
	connection.SetPongHandler(func(string) error {
		return connection.SetReadDeadline(time.Now().Add(60 * time.Second))
	})
	eventsChannel, unsubscribe := h.hub.Subscribe()
	defer unsubscribe()

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			messageType, _, err := connection.ReadMessage()
			if err != nil || messageType == websocket.TextMessage || messageType == websocket.BinaryMessage {
				return
			}
		}
	}()

	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-readerDone:
			return
		case event, open := <-eventsChannel:
			if !open {
				return
			}
			if err := connection.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
				return
			}
			if err := connection.WriteJSON(event); err != nil {
				return
			}
		case <-ticker.C:
			deadline := time.Now().Add(10 * time.Second)
			if err := connection.WriteControl(websocket.PingMessage, nil, deadline); err != nil {
				return
			}
		}
	}
}

func pagination(r *http.Request) (int, int, error) {
	limit := 50
	offset := 0
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 200 {
			return 0, 0, errors.New("limit must be between 1 and 200")
		}
		limit = parsed
	}
	if value := r.URL.Query().Get("offset"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 0 {
			return 0, 0, errors.New("offset must be zero or greater")
		}
		offset = parsed
	}
	return limit, offset, nil
}

func parseLogFilter(r *http.Request) (store.LogFilter, error) {
	query := r.URL.Query()
	filter := store.LogFilter{
		Search: strings.TrimSpace(query.Get("q")),
		Method: strings.ToUpper(strings.TrimSpace(query.Get("method"))),
		Status: strings.TrimSpace(query.Get("status")),
	}
	if len(filter.Search) > 128 || strings.ContainsAny(filter.Search, "\r\n\x00") {
		return store.LogFilter{}, errors.New("search query must be at most 128 characters")
	}
	if len(filter.Method) > 16 {
		return store.LogFilter{}, errors.New("method filter must be at most 16 characters")
	}
	for _, character := range filter.Method {
		if character < 'A' || character > 'Z' {
			return store.LogFilter{}, errors.New("method filter must contain letters only")
		}
	}
	switch filter.Status {
	case "", "blocked", "2xx", "3xx", "4xx", "5xx":
	default:
		return store.LogFilter{}, errors.New("status filter must be blocked, 2xx, 3xx, 4xx, or 5xx")
	}
	if value := query.Get("from"); value != "" {
		from, err := time.Parse("2006-01-02", value)
		if err != nil {
			return store.LogFilter{}, errors.New("from filter must be a date in YYYY-MM-DD format")
		}
		filter.From = from.UTC()
	}
	if value := query.Get("to"); value != "" {
		to, err := time.Parse("2006-01-02", value)
		if err != nil {
			return store.LogFilter{}, errors.New("to filter must be a date in YYYY-MM-DD format")
		}
		filter.To = to.UTC().AddDate(0, 0, 1)
	}
	if !filter.From.IsZero() && !filter.To.IsZero() && !filter.From.Before(filter.To) {
		return store.LogFilter{}, errors.New("from date must not be after to date")
	}
	return filter, nil
}

func parseResourceID(path, prefix string) (int64, error) {
	if !strings.HasPrefix(path, prefix) {
		return 0, errors.New("invalid resource path")
	}
	value := strings.TrimPrefix(path, prefix)
	if value == "" || strings.Contains(value, "/") {
		return 0, errors.New("invalid resource ID")
	}
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id < 1 {
		return 0, errors.New("invalid resource ID")
	}
	return id, nil
}

func (h *Handler) recordConnectionSample(ctx context.Context, connections []system.Connection) error {
	now := time.Now().UTC()
	h.historyMu.Lock()
	defer h.historyMu.Unlock()
	if !h.lastHistorySample.IsZero() && now.Sub(h.lastHistorySample) < time.Minute {
		return nil
	}

	sample := model.ConnectionSample{CapturedAt: now, Total: int64(len(connections))}
	for _, connection := range connections {
		switch {
		case strings.EqualFold(connection.State, "ESTABLISHED"):
			sample.Established++
		case strings.EqualFold(connection.State, "TIME_WAIT"):
			sample.TimeWait++
		default:
			sample.Other++
		}
	}
	if err := h.store.AddConnectionSample(ctx, sample); err != nil {
		return err
	}
	h.lastHistorySample = now
	return nil
}

func methodNotAllowed(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("failed to encode API response: %v", err)
	}
}
