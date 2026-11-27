package proxy

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nettrace-ai/internal/detection"
	"nettrace-ai/internal/events"
	"nettrace-ai/internal/localnet"
	"nettrace-ai/internal/model"
	"nettrace-ai/internal/store"
)

type Handler struct {
	store     *store.Store
	hub       *events.Hub
	detector  *detection.Detector
	allow     Allowlist
	transport *http.Transport
}

func NewHandler(database *store.Store, hub *events.Hub, detector *detection.Detector, allow Allowlist) *Handler {
	return &Handler{
		store:    database,
		hub:      hub,
		detector: detector,
		allow:    allow,
		transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			IdleConnTimeout:       60 * time.Second,
			MaxIdleConnsPerHost:   4,
		},
	}
}

func (h *Handler) Close() {
	h.transport.CloseIdleConnections()
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		h.serveConnect(w, r)
		return
	}
	h.serveHTTP(w, r)
}

func (h *Handler) serveHTTP(w http.ResponseWriter, r *http.Request) {
	target := r.URL
	if target == nil || !target.IsAbs() || target.Hostname() == "" || target.User != nil {
		http.Error(w, "proxy requires an absolute HTTP URL", http.StatusBadRequest)
		return
	}
	host := normalizeHost(target.Hostname())
	if target.Scheme != "http" || !allowedHTTPPort(host, target.Port()) {
		h.deny(w, r, target.Hostname(), safePath(target), "only allowlisted HTTP hosts on supported ports are accepted")
		return
	}
	if !h.allow.Contains(host) {
		h.deny(w, r, host, safePath(target), "destination is not in the configured allowlist")
		return
	}

	entry := h.newEntry(r, host, safePath(target), "forwarded")
	id, err := h.store.StartLog(r.Context(), entry)
	if err != nil {
		http.Error(w, "traffic logging is unavailable", http.StatusServiceUnavailable)
		return
	}
	entry.ID = id
	started := time.Now()

	outbound := r.Clone(r.Context())
	outbound.RequestURI = ""
	outbound.Host = target.Host
	outbound.Header = r.Header.Clone()
	removeHopHeaders(outbound.Header)
	outbound.Header.Del("Proxy-Authorization")
	outbound.Header.Del("Proxy-Connection")
	bodyCounter := &countingReadCloser{ReadCloser: outbound.Body}
	if outbound.Body != nil {
		outbound.Body = bodyCounter
	}

	response, err := h.transport.RoundTrip(outbound)
	if err != nil {
		entry.Status = http.StatusBadGateway
		h.complete(entry, started, bodyCounter.count, 0)
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	removeHopHeaders(response.Header)
	copyHeaders(w.Header(), response.Header)
	w.WriteHeader(response.StatusCode)
	bytesOut, copyErr := io.Copy(w, response.Body)
	entry.Status = response.StatusCode
	h.complete(entry, started, bodyCounter.count, bytesOut)
	if copyErr != nil {
		log.Printf("proxy response copy failed for log %d: %v", entry.ID, copyErr)
	}
}

func allowedHTTPPort(host, port string) bool {
	if port == "" || port == "80" {
		return true
	}
	return port == "8080" && localnet.IsLoopbackHost(net.JoinHostPort(host, port))
}

func (h *Handler) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := connectTarget(r.Host)
	if err != nil {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	if port != "443" || !h.allow.Contains(host) {
		h.deny(w, r, host, "", "CONNECT is limited to allowlisted hosts on port 443")
		return
	}

	entry := h.newEntry(r, host, "", "https_tunnel")
	id, err := h.store.StartLog(r.Context(), entry)
	if err != nil {
		http.Error(w, "traffic logging is unavailable", http.StatusServiceUnavailable)
		return
	}
	entry.ID = id
	started := time.Now()

	upstream, err := (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).
		DialContext(r.Context(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		entry.Status = http.StatusBadGateway
		h.complete(entry, started, 0, 0)
		http.Error(w, "upstream connection failed", http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		entry.Status = http.StatusInternalServerError
		h.complete(entry, started, 0, 0)
		http.Error(w, "CONNECT is not supported by this server", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		upstream.Close()
		entry.Status = http.StatusInternalServerError
		h.complete(entry, started, 0, 0)
		return
	}
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		client.Close()
		upstream.Close()
		entry.Status = http.StatusBadGateway
		h.complete(entry, started, 0, 0)
		return
	}
	if err := buffered.Flush(); err != nil {
		client.Close()
		upstream.Close()
		entry.Status = http.StatusBadGateway
		h.complete(entry, started, 0, 0)
		return
	}

	type copyResult struct {
		fromClient bool
		bytes      int64
	}
	results := make(chan copyResult, 2)
	go func() {
		count, _ := io.Copy(upstream, io.MultiReader(buffered.Reader, client))
		if writer, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = writer.CloseWrite()
		}
		results <- copyResult{fromClient: true, bytes: count}
	}()
	go func() {
		count, _ := io.Copy(client, upstream)
		if writer, ok := client.(interface{ CloseWrite() error }); ok {
			_ = writer.CloseWrite()
		}
		results <- copyResult{bytes: count}
	}()
	first, second := <-results, <-results
	client.Close()
	upstream.Close()

	for _, result := range []copyResult{first, second} {
		if result.fromClient {
			entry.BytesIn += result.bytes
		} else {
			entry.BytesOut += result.bytes
		}
	}
	entry.Status = http.StatusOK
	h.complete(entry, started, entry.BytesIn, entry.BytesOut)
}

func (h *Handler) deny(w http.ResponseWriter, r *http.Request, host, path, reason string) {
	entry := h.newEntry(r, host, path, "blocked")
	started := time.Now()
	id, err := h.store.StartLog(r.Context(), entry)
	if err != nil {
		http.Error(w, "traffic logging is unavailable", http.StatusServiceUnavailable)
		return
	}
	entry.ID = id
	entry.Status = http.StatusForbidden
	if err := h.store.FinishLog(r.Context(), id, entry.Status, time.Since(started), 0, 0); err != nil {
		http.Error(w, "traffic logging is unavailable", http.StatusServiceUnavailable)
		return
	}
	entry.DurationMS = time.Since(started).Milliseconds()
	h.publish(entry)
	http.Error(w, reason, http.StatusForbidden)
}

func (h *Handler) complete(entry model.TrafficLog, started time.Time, bytesIn, bytesOut int64) {
	duration := time.Since(started)
	entry.DurationMS = duration.Milliseconds()
	entry.BytesIn = bytesIn
	entry.BytesOut = bytesOut
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := h.store.FinishLog(ctx, entry.ID, entry.Status, duration, bytesIn, bytesOut); err != nil {
		log.Printf("failed to finish traffic log %d: %v", entry.ID, err)
		return
	}
	h.publish(entry)
}

func (h *Handler) publish(entry model.TrafficLog) {
	h.hub.Publish(model.Event{Type: "traffic", Traffic: &entry})
	for _, alert := range h.detector.Observe(entry) {
		alert.TrafficID = entry.ID
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		stored, err := h.store.AddAlert(ctx, alert)
		cancel()
		if err != nil {
			log.Printf("failed to store detection alert for log %d: %v", entry.ID, err)
			continue
		}
		h.hub.Publish(model.Event{Type: "alert", Alert: &stored})
	}
}

func (h *Handler) newEntry(r *http.Request, host, path, category string) model.TrafficLog {
	sourceIP := r.RemoteAddr
	if parsed, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		sourceIP = parsed
	}
	return model.TrafficLog{
		CreatedAt: time.Now().UTC(),
		Method:    r.Method,
		Host:      host,
		Path:      path,
		SourceIP:  sourceIP,
		Category:  category,
	}
}

func connectTarget(target string) (string, string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		port = "443"
	}
	if host == "" {
		return "", "", fmt.Errorf("empty CONNECT host")
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", "", fmt.Errorf("invalid CONNECT port")
	}
	return normalizeHost(host), port, nil
}

func safePath(target *url.URL) string {
	path := target.EscapedPath()
	if path == "" {
		return "/"
	}
	return path
}

func removeHopHeaders(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Proxy-Connection",
	} {
		header.Del(name)
	}
}

func copyHeaders(destination, source http.Header) {
	for name, values := range source {
		for _, value := range values {
			destination.Add(name, value)
		}
	}
}

type countingReadCloser struct {
	io.ReadCloser
	count int64
}

func (c *countingReadCloser) Read(buffer []byte) (int, error) {
	count, err := c.ReadCloser.Read(buffer)
	c.count += int64(count)
	return count, err
}
