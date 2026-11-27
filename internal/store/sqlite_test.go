package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"nettrace-ai/internal/model"
)

func TestDeleteLogsAlsoDeletesRelatedAlerts(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	ctx := context.Background()
	id, err := database.StartLog(ctx, model.TrafficLog{
		Method:   "GET",
		Host:     "example.test",
		Path:     "/",
		SourceIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.FinishLog(ctx, id, 200, time.Millisecond, 0, 12); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AddAlert(ctx, model.Alert{
		Rule:      "test_rule",
		Severity:  "notice",
		Message:   "test alert",
		TrafficID: id,
	}); err != nil {
		t.Fatal(err)
	}

	if err := database.DeleteLogs(ctx); err != nil {
		t.Fatal(err)
	}
	logs, err := database.ListLogs(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := database.ListAlerts(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 0 || len(alerts) != 0 {
		t.Fatalf("after deleting logs, got %d logs and %d alerts; want neither", len(logs), len(alerts))
	}
}

func TestListLogsFilteredAndHostSummaries(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	ctx := context.Background()
	for _, entry := range []model.TrafficLog{
		{Method: "GET", Host: "Example.test", Path: "/api", SourceIP: "127.0.0.1"},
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
		if err := database.FinishLog(ctx, id, status, time.Millisecond, 10, 20); err != nil {
			t.Fatal(err)
		}
	}

	today := time.Now().UTC().Truncate(24 * time.Hour)
	items, err := database.ListLogsFiltered(ctx, 10, 0, LogFilter{
		Search: "EXAMPLE",
		Method: "GET",
		Status: "2xx",
		From:   today,
		To:     today.AddDate(0, 0, 1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Host != "Example.test" {
		t.Fatalf("filtered logs = %+v, want the matching Example.test request", items)
	}

	summaries, err := database.HostSummaries(ctx, time.Now().UTC().Add(-24*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 2 || summaries[0].Requests != 1 || summaries[0].Bytes != 30 {
		t.Fatalf("host summaries = %+v, want two hosts with 30 bytes each", summaries)
	}
}

func TestRetentionPrunesLogsAlertsAndConnectionHistory(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	oldID, err := database.StartLog(ctx, model.TrafficLog{
		Method: "GET", Host: "old.test", Path: "/", SourceIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE traffic_logs SET created_at = ? WHERE id = ?`,
		now.AddDate(0, 0, -8).UnixNano(), oldID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AddAlert(ctx, model.Alert{
		Rule: "old_rule", Severity: "notice", Message: "expired", TrafficID: oldID,
	}); err != nil {
		t.Fatal(err)
	}
	recentID, err := database.StartLog(ctx, model.TrafficLog{
		Method: "GET", Host: "recent.test", Path: "/", SourceIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AddConnectionSample(ctx, model.ConnectionSample{
		CapturedAt: now.AddDate(0, 0, -8), Total: 3,
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.AddConnectionSample(ctx, model.ConnectionSample{
		CapturedAt: now, Total: 2,
	}); err != nil {
		t.Fatal(err)
	}

	days, err := database.RetentionDays(ctx)
	if err != nil || days != 0 {
		t.Fatalf("default retention = %d, error = %v; want unlimited (0)", days, err)
	}
	if err := database.SetRetentionDays(ctx, 7, now); err != nil {
		t.Fatal(err)
	}
	logs, err := database.ListLogs(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := database.ListAlerts(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	history, err := database.ListConnectionHistory(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].ID != recentID || len(alerts) != 0 || len(history) != 1 {
		t.Fatalf("after pruning: logs=%+v alerts=%+v history=%+v", logs, alerts, history)
	}

	if err := database.SetRetentionDays(ctx, 0, now); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE traffic_logs SET created_at = ? WHERE id = ?`,
		now.AddDate(0, 0, -100).UnixNano(), recentID); err != nil {
		t.Fatal(err)
	}
	if err := database.PruneExpired(ctx, now); err != nil {
		t.Fatal(err)
	}
	logs, err = database.ListLogs(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("unlimited retention removed a log: %+v", logs)
	}
}

func TestConnectionHistoryIsReturnedChronologically(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "nettrace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	for _, sample := range []model.ConnectionSample{
		{CapturedAt: now.Add(time.Minute), Total: 2},
		{CapturedAt: now, Total: 1},
	} {
		if err := database.AddConnectionSample(ctx, sample); err != nil {
			t.Fatal(err)
		}
	}
	history, err := database.ListConnectionHistory(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 || history[0].Total != 1 || history[1].Total != 2 {
		t.Fatalf("connection history = %+v, want chronological order", history)
	}
}
