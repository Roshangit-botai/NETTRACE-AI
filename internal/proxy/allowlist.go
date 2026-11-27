package proxy

import (
	"fmt"
	"net"
	"strings"
)

type Allowlist map[string]struct{}

func NewAllowlist(hosts []string) (Allowlist, error) {
	allowed := make(Allowlist, len(hosts))
	for _, entry := range hosts {
		host := normalizeHost(entry)
		if host == "" || strings.ContainsAny(host, "*/@") {
			return nil, fmt.Errorf("invalid allowlisted host %q; enter exact hostnames or IP addresses only", entry)
		}
		if net.ParseIP(host) == nil && (strings.ContainsAny(host, " /:@") || !validHostname(host)) {
			return nil, fmt.Errorf("invalid allowlisted hostname %q", entry)
		}
		allowed[host] = struct{}{}
	}
	return allowed, nil
}

func (a Allowlist) Contains(host string) bool {
	_, exists := a[normalizeHost(host)]
	return exists
}

func normalizeHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func validHostname(host string) bool {
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') &&
				character != '-' {
				return false
			}
		}
	}
	return true
}
