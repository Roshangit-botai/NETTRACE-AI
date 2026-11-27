package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nettrace-ai/internal/model"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

type LogFilter struct {
	Search string
	Method string
	Status string
	From   time.Time
	To     time.Time
}

func Open(path string) (*Store, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open SQLite database: %w", err)
	}
	db.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect to SQLite database: %w", err)
	}

	store := &Store{db: db}
	if err := store.initialize(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if err := store.PruneExpired(ctx, time.Now().UTC()); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) initialize(ctx context.Context) error {
	pragmas := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA journal_mode = WAL",
	}
	for _, statement := range pragmas {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("configure SQLite: %w", err)
		}
	}

	statements := []string{
		`CREATE TABLE IF NOT EXISTS traffic_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			created_at INTEGER NOT NULL,
			method TEXT NOT NULL,
			host TEXT NOT NULL,
			path TEXT NOT NULL,
			status INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			bytes_in INTEGER NOT NULL DEFAULT 0,
			bytes_out INTEGER NOT NULL DEFAULT 0,
			source_ip TEXT NOT NULL DEFAULT '',
			category TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS traffic_logs_created_at ON traffic_logs(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS traffic_logs_host ON traffic_logs(host)`,
		`CREATE TABLE IF NOT EXISTS alerts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			created_at INTEGER NOT NULL,
			rule TEXT NOT NULL,
			severity TEXT NOT NULL,
			message TEXT NOT NULL,
			traffic_id INTEGER NOT NULL REFERENCES traffic_logs(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS alerts_created_at ON alerts(created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS app_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS connection_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			captured_at INTEGER NOT NULL,
			total INTEGER NOT NULL,
			established INTEGER NOT NULL,
			time_wait INTEGER NOT NULL,
			other INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS connection_history_captured_at ON connection_history(captured_at DESC)`,
	}
	for _, statement := range statements {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize SQLite schema: %w", err)
		}
	}
	return nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) StartLog(ctx context.Context, entry model.TrafficLog) (int64, error) {
	entry.CreatedAt = time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `INSERT INTO traffic_logs
		(created_at, method, host, path, source_ip, category)
		VALUES (?, ?, ?, ?, ?, ?)`,
		entry.CreatedAt.UnixNano(), entry.Method, entry.Host, entry.Path, entry.SourceIP, entry.Category)
	if err != nil {
		return 0, fmt.Errorf("store traffic log: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read traffic log ID: %w", err)
	}
	return id, nil
}

func (s *Store) FinishLog(ctx context.Context, id int64, status int, duration time.Duration, bytesIn, bytesOut int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE traffic_logs
		SET status = ?, duration_ms = ?, bytes_in = ?, bytes_out = ?
		WHERE id = ?`, status, duration.Milliseconds(), bytesIn, bytesOut, id)
	if err != nil {
		return fmt.Errorf("finish traffic log: %w", err)
	}
	return nil
}

func (s *Store) ListLogs(ctx context.Context, limit, offset int) ([]model.TrafficLog, error) {
	return s.ListLogsFiltered(ctx, limit, offset, LogFilter{})
}

func (s *Store) ListLogsFiltered(ctx context.Context, limit, offset int, filter LogFilter) ([]model.TrafficLog, error) {
	conditions := []string{"1 = 1"}
	args := make([]any, 0, 8)
	if filter.Search != "" {
		conditions = append(conditions, `(instr(lower(host), lower(?)) > 0 OR
			instr(lower(path), lower(?)) > 0 OR instr(lower(method), lower(?)) > 0)`)
		args = append(args, filter.Search, filter.Search, filter.Search)
	}
	if filter.Method != "" {
		conditions = append(conditions, "upper(method) = ?")
		args = append(args, filter.Method)
	}
	switch filter.Status {
	case "blocked":
		conditions = append(conditions, "category = 'blocked'")
	case "2xx", "3xx", "4xx", "5xx":
		class := int64(filter.Status[0]-'0') * 100
		conditions = append(conditions, "status >= ? AND status < ?")
		args = append(args, class, class+100)
	}
	if !filter.From.IsZero() {
		conditions = append(conditions, "created_at >= ?")
		args = append(args, filter.From.UTC().UnixNano())
	}
	if !filter.To.IsZero() {
		conditions = append(conditions, "created_at < ?")
		args = append(args, filter.To.UTC().UnixNano())
	}
	query := `SELECT id, created_at, method, host, path, status,
		duration_ms, bytes_in, bytes_out, source_ip, category
		FROM traffic_logs WHERE ` + strings.Join(conditions, " AND ") + `
		ORDER BY id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query traffic logs: %w", err)
	}
	defer rows.Close()

	logs := make([]model.TrafficLog, 0)
	for rows.Next() {
		entry, err := scanLog(rows)
		if err != nil {
			return nil, fmt.Errorf("read traffic log: %w", err)
		}
		logs = append(logs, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate traffic logs: %w", err)
	}
	return logs, nil
}

func (s *Store) GetLog(ctx context.Context, id int64) (model.TrafficLog, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, created_at, method, host, path, status,
		duration_ms, bytes_in, bytes_out, source_ip, category
		FROM traffic_logs WHERE id = ?`, id)
	entry, err := scanLog(row)
	if err != nil {
		return model.TrafficLog{}, fmt.Errorf("query traffic log: %w", err)
	}
	return entry, nil
}

func (s *Store) ListAlerts(ctx context.Context, limit, offset int) ([]model.Alert, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, created_at, rule, severity, message, traffic_id
		FROM alerts ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("query alerts: %w", err)
	}
	defer rows.Close()

	alerts := make([]model.Alert, 0)
	for rows.Next() {
		var alert model.Alert
		var createdAt int64
		if err := rows.Scan(&alert.ID, &createdAt, &alert.Rule, &alert.Severity, &alert.Message, &alert.TrafficID); err != nil {
			return nil, fmt.Errorf("read alert: %w", err)
		}
		alert.CreatedAt = time.Unix(0, createdAt).UTC()
		alerts = append(alerts, alert)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate alerts: %w", err)
	}
	return alerts, nil
}

func (s *Store) GetAlert(ctx context.Context, id int64) (model.Alert, error) {
	var alert model.Alert
	var createdAt int64
	err := s.db.QueryRowContext(ctx, `SELECT id, created_at, rule, severity, message, traffic_id
		FROM alerts WHERE id = ?`, id).Scan(
		&alert.ID, &createdAt, &alert.Rule, &alert.Severity, &alert.Message, &alert.TrafficID)
	if err != nil {
		return model.Alert{}, fmt.Errorf("query alert: %w", err)
	}
	alert.CreatedAt = time.Unix(0, createdAt).UTC()
	return alert, nil
}

func (s *Store) AddAlert(ctx context.Context, alert model.Alert) (model.Alert, error) {
	alert.CreatedAt = time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `INSERT INTO alerts
		(created_at, rule, severity, message, traffic_id) VALUES (?, ?, ?, ?, ?)`,
		alert.CreatedAt.UnixNano(), alert.Rule, alert.Severity, alert.Message, alert.TrafficID)
	if err != nil {
		return model.Alert{}, fmt.Errorf("store alert: %w", err)
	}
	alert.ID, err = result.LastInsertId()
	if err != nil {
		return model.Alert{}, fmt.Errorf("read alert ID: %w", err)
	}
	return alert, nil
}

func (s *Store) HostSummaries(ctx context.Context, from time.Time, limit int) ([]model.HostSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT lower(host), COUNT(*),
		COALESCE(SUM(CASE WHEN category = 'blocked' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(bytes_in + bytes_out), 0), MAX(created_at)
		FROM traffic_logs WHERE created_at >= ?
		GROUP BY lower(host) ORDER BY COUNT(*) DESC, lower(host) ASC LIMIT ?`,
		from.UTC().UnixNano(), limit)
	if err != nil {
		return nil, fmt.Errorf("query destination summaries: %w", err)
	}
	defer rows.Close()

	summaries := make([]model.HostSummary, 0)
	for rows.Next() {
		var summary model.HostSummary
		var lastSeen int64
		if err := rows.Scan(&summary.Host, &summary.Requests, &summary.Blocked, &summary.Bytes, &lastSeen); err != nil {
			return nil, fmt.Errorf("read destination summary: %w", err)
		}
		summary.LastSeen = time.Unix(0, lastSeen).UTC()
		summaries = append(summaries, summary)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate destination summaries: %w", err)
	}
	return summaries, nil
}

func (s *Store) AddConnectionSample(ctx context.Context, sample model.ConnectionSample) error {
	if sample.CapturedAt.IsZero() {
		sample.CapturedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO connection_history
		(captured_at, total, established, time_wait, other) VALUES (?, ?, ?, ?, ?)`,
		sample.CapturedAt.UTC().UnixNano(), sample.Total, sample.Established, sample.TimeWait, sample.Other)
	if err != nil {
		return fmt.Errorf("store connection history: %w", err)
	}
	return nil
}

func (s *Store) ListConnectionHistory(ctx context.Context, limit int) ([]model.ConnectionSample, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT captured_at, total, established, time_wait, other
		FROM (SELECT captured_at, total, established, time_wait, other
			FROM connection_history ORDER BY captured_at DESC LIMIT ?)
		ORDER BY captured_at ASC`, limit)
	if err != nil {
		return nil, fmt.Errorf("query connection history: %w", err)
	}
	defer rows.Close()

	samples := make([]model.ConnectionSample, 0)
	for rows.Next() {
		var sample model.ConnectionSample
		var capturedAt int64
		if err := rows.Scan(&capturedAt, &sample.Total, &sample.Established, &sample.TimeWait, &sample.Other); err != nil {
			return nil, fmt.Errorf("read connection history: %w", err)
		}
		sample.CapturedAt = time.Unix(0, capturedAt).UTC()
		samples = append(samples, sample)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate connection history: %w", err)
	}
	return samples, nil
}

func (s *Store) RetentionDays(ctx context.Context) (int, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM app_settings WHERE key = 'retention_days'`).Scan(&value)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read retention setting: %w", err)
	}
	days, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("parse retention setting: %w", err)
	}
	if !validRetentionDays(days) {
		return 0, fmt.Errorf("invalid stored retention setting: %d", days)
	}
	return days, nil
}

func (s *Store) SetRetentionDays(ctx context.Context, days int, now time.Time) error {
	if !validRetentionDays(days) {
		return fmt.Errorf("retention days must be 0, 7, 30, or 90")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin retention update: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `INSERT INTO app_settings (key, value)
		VALUES ('retention_days', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		fmt.Sprintf("%d", days)); err != nil {
		return fmt.Errorf("save retention setting: %w", err)
	}
	if err := pruneExpiredTx(ctx, tx, days, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit retention update: %w", err)
	}
	return nil
}

func (s *Store) PruneExpired(ctx context.Context, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin retention cleanup: %w", err)
	}
	defer tx.Rollback()

	var value string
	err = tx.QueryRowContext(ctx, `SELECT value FROM app_settings WHERE key = 'retention_days'`).Scan(&value)
	if err == sql.ErrNoRows {
		return tx.Commit()
	}
	if err != nil {
		return fmt.Errorf("read retention setting: %w", err)
	}
	days, err := strconv.Atoi(value)
	if err != nil {
		return fmt.Errorf("parse retention setting: %w", err)
	}
	if !validRetentionDays(days) {
		return fmt.Errorf("invalid stored retention setting: %d", days)
	}
	if err := pruneExpiredTx(ctx, tx, days, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit retention cleanup: %w", err)
	}
	return nil
}

func pruneExpiredTx(ctx context.Context, tx *sql.Tx, days int, now time.Time) error {
	if days == 0 {
		return nil
	}
	cutoff := now.UTC().AddDate(0, 0, -days).UnixNano()
	if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_logs WHERE created_at < ?`, cutoff); err != nil {
		return fmt.Errorf("delete expired traffic logs: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM connection_history WHERE captured_at < ?`, cutoff); err != nil {
		return fmt.Errorf("delete expired connection history: %w", err)
	}
	return nil
}

func validRetentionDays(days int) bool {
	return days == 0 || days == 7 || days == 30 || days == 90
}

func (s *Store) Summary(ctx context.Context) (model.Summary, error) {
	var summary model.Summary
	err := s.db.QueryRowContext(ctx, `SELECT
		COUNT(*),
		COALESCE(SUM(CASE WHEN category = 'blocked' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(bytes_in), 0),
		COALESCE(SUM(bytes_out), 0)
		FROM traffic_logs`).Scan(&summary.Requests, &summary.Blocked, &summary.BytesIn, &summary.BytesOut)
	if err != nil {
		return model.Summary{}, fmt.Errorf("summarize traffic logs: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts`).Scan(&summary.Alerts); err != nil {
		return model.Summary{}, fmt.Errorf("count alerts: %w", err)
	}
	return summary, nil
}

func (s *Store) DeleteLogs(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin data deletion: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_logs`); err != nil {
		return fmt.Errorf("delete traffic logs: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM connection_history`); err != nil {
		return fmt.Errorf("delete connection history: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit data deletion: %w", err)
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanLog(row scanner) (model.TrafficLog, error) {
	var entry model.TrafficLog
	var createdAt int64
	err := row.Scan(&entry.ID, &createdAt, &entry.Method, &entry.Host, &entry.Path, &entry.Status,
		&entry.DurationMS, &entry.BytesIn, &entry.BytesOut, &entry.SourceIP, &entry.Category)
	if err != nil {
		return model.TrafficLog{}, err
	}
	entry.CreatedAt = time.Unix(0, createdAt).UTC()
	return entry, nil
}
