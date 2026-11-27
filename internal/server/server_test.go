package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"nettrace-ai/internal/capture"
	"nettrace-ai/internal/events"
	"nettrace-ai/internal/model"
	"nettrace-ai/internal/store"
	"nettrace-ai/internal/system"
)

func TestHostInventoryUpdateFeedsStatus(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	monitor, err := capture.New("")
	if err != nil {
		t.Fatal(err)
	}
	handler := &Handler{capture: monitor, store: database, hub: events.NewHub(), allowedHostCount: 1}

	body := `{"devices":[{"ip":"192.168.1.10","mac":"00:11:22:33:44:55"}],"connections":[{"local_address":"127.0.0.1:50000","remote_address":"127.0.0.1:8080","state":"ESTABLISHED"}]}`
	request := httptest.NewRequest(http.MethodPost, "/api/host-inventory", strings.NewReader(body))
	response := httptest.NewRecorder()
	handler.hostInventoryUpdate(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("inventory POST returned status %d: %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	response = httptest.NewRecorder()
	handler.status(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status GET returned %d: %s", response.Code, response.Body.String())
	}
	var status statusResponse
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if status.InventorySource != "windows_host" || len(status.Devices) != 1 || len(status.Connections) != 1 {
		t.Fatalf("status did not use host inventory: %+v", status)
	}
}

func TestHostInventoryUpdateRejectsInvalidIP(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	monitor, err := capture.New("")
	if err != nil {
		t.Fatal(err)
	}
	handler := &Handler{capture: monitor, store: database, hub: events.NewHub()}
	body := `{"devices":[{"ip":"not-an-ip","mac":"00:11:22:33:44:55"}],"connections":[]}`
	request := httptest.NewRequest(http.MethodPost, "/api/host-inventory", bytes.NewBufferString(body))
	response := httptest.NewRecorder()
	handler.hostInventoryUpdate(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid inventory returned status %d", response.Code)
	}
}

func TestStaleHostInventoryIsNotReturned(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	monitor, err := capture.New("")
	if err != nil {
		t.Fatal(err)
	}
	handler := &Handler{capture: monitor, store: database, hub: events.NewHub()}
	handler.hostInventory = &hostInventoryPayload{}
	handler.hostInventoryAt = time.Now().Add(-16 * time.Second)

	request := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	response := httptest.NewRecorder()
	handler.status(response, request)
	var status statusResponse
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if status.InventorySource == "windows_host" {
		t.Fatal("stale host inventory must not be reported as current")
	}
}

func TestCaptureControlValidatesAndReportsUnavailableCapture(t *testing.T) {
	monitor, err := capture.New("")
	if err != nil {
		t.Fatal(err)
	}
	handler := &Handler{capture: monitor}

	for _, body := range []string{
		`{}`,
		`{"enabled":"yes"}`,
		`{"enabled":false,"extra":true}`,
		`{"enabled":false} {}`,
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/capture", strings.NewReader(body))
		response := httptest.NewRecorder()
		handler.captureControl(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid capture request %q returned status %d", body, response.Code)
		}
	}

	request := httptest.NewRequest(http.MethodPost, "/api/capture", strings.NewReader(`{"enabled":true}`))
	response := httptest.NewRecorder()
	handler.captureControl(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("capture start without configured interface returned status %d: %s", response.Code, response.Body.String())
	}
	snapshot := monitor.Snapshot()
	if snapshot.Enabled || snapshot.Error == "" {
		t.Fatalf("unavailable capture should remain off and report an error: %+v", snapshot)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/capture", strings.NewReader(`{"enabled":false}`))
	response = httptest.NewRecorder()
	handler.captureControl(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("capture stop returned status %d: %s", response.Code, response.Body.String())
	}
	if err := json.NewDecoder(response.Body).Decode(&snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.Enabled {
		t.Fatalf("capture should remain off after stop: %+v", snapshot)
	}
}

func TestLogsEndpointAppliesFiltersAndValidatesDates(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	for _, entry := range []model.TrafficLog{
		{Method: "GET", Host: "example.test", Path: "/api", SourceIP: "127.0.0.1"},
		{Method: "POST", Host: "other.test", Path: "/submit", SourceIP: "127.0.0.1", Category: "blocked"},
	} {
		id, err := database.StartLog(ctx, entry)
		if err != nil {
			t.Fatal(err)
		}
		status := 200
		if entry.Category == "blocked" {
			status = 403
		}
		if err := database.FinishLog(ctx, id, status, time.Millisecond, 1, 2); err != nil {
			t.Fatal(err)
		}
	}
	handler := &Handler{store: database, hub: events.NewHub()}

	request := httptest.NewRequest(http.MethodGet, "/api/logs?q=EXAMPLE&method=get&status=2xx", nil)
	response := httptest.NewRecorder()
	handler.logs(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("filtered logs returned %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Items []model.TrafficLog `json:"items"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 1 || result.Items[0].Host != "example.test" {
		t.Fatalf("filtered logs = %+v, want only example.test", result.Items)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/logs?from=2026-02-31", nil)
	response = httptest.NewRecorder()
	handler.logs(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid date returned status %d, want 400", response.Code)
	}
}

func TestRetentionEndpointValidatesAndPersistsSetting(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	handler := &Handler{store: database}

	request := httptest.NewRequest(http.MethodGet, "/api/settings/retention", nil)
	response := httptest.NewRecorder()
	handler.retention(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"days":0`) {
		t.Fatalf("default retention returned %d: %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPut, "/api/settings/retention", strings.NewReader(`{"days":14}`))
	response = httptest.NewRecorder()
	handler.retention(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unsupported retention returned %d, want 400", response.Code)
	}

	request = httptest.NewRequest(http.MethodPut, "/api/settings/retention", strings.NewReader(`{"days":30}`))
	response = httptest.NewRecorder()
	handler.retention(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("valid retention returned %d: %s", response.Code, response.Body.String())
	}
	days, err := database.RetentionDays(request.Context())
	if err != nil || days != 30 {
		t.Fatalf("stored retention = %d, error = %v; want 30", days, err)
	}
}

func TestAlertExplanationReturnsRuleExplanation(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	trafficID, err := database.StartLog(ctx, model.TrafficLog{
		Method: "GET", Host: "example.test", Path: "/", SourceIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	alert, err := database.AddAlert(ctx, model.Alert{
		Rule: "repeated_blocked_destination", Severity: "warning", Message: "Repeated blocks",
		TrafficID: trafficID,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := &Handler{store: database}

	request := httptest.NewRequest(http.MethodGet, "/api/explain-alert/"+strconv.FormatInt(alert.ID, 10), nil)
	response := httptest.NewRecorder()
	handler.alertExplanation(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "misconfigured client") {
		t.Fatalf("alert explanation returned %d: %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/explain-alert/999", nil)
	response = httptest.NewRecorder()
	handler.alertExplanation(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing alert returned status %d, want 404", response.Code)
	}
}

func TestStatusRecordsAggregateConnectionHistoryAtMinuteIntervals(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	monitor, err := capture.New("")
	if err != nil {
		t.Fatal(err)
	}
	handler := &Handler{capture: monitor, store: database}
	handler.hostInventory = &hostInventoryPayload{
		Connections: []system.Connection{
			{LocalAddress: "127.0.0.1:1", RemoteAddress: "127.0.0.1:2", State: "ESTABLISHED"},
			{LocalAddress: "127.0.0.1:3", RemoteAddress: "127.0.0.1:4", State: "TIME_WAIT"},
			{LocalAddress: "127.0.0.1:5", RemoteAddress: "127.0.0.1:6", State: "CLOSE_WAIT"},
		},
	}
	handler.hostInventoryAt = time.Now()
	for index := 0; index < 2; index++ {
		request := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		response := httptest.NewRecorder()
		handler.status(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("status returned %d: %s", response.Code, response.Body.String())
		}
	}
	history, err := database.ListConnectionHistory(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].Total != 3 || history[0].Established != 1 ||
		history[0].TimeWait != 1 || history[0].Other != 1 {
		t.Fatalf("connection history = %+v, want one aggregate sample with each state category", history)
	}
}
