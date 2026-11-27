package proxy

import "testing"

func TestAllowlistUsesExactNormalizedHosts(t *testing.T) {
	allowed, err := NewAllowlist([]string{" Example.COM ", "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	if !allowed.Contains("example.com") || !allowed.Contains("192.0.2.10") {
		t.Fatal("configured hosts should be matched case-insensitively and exactly")
	}
	if allowed.Contains("sub.example.com") {
		t.Fatal("subdomains must not be implicitly allowlisted")
	}
}

func TestAllowlistRejectsWildcards(t *testing.T) {
	if _, err := NewAllowlist([]string{"*.example.com"}); err == nil {
		t.Fatal("wildcard host should be rejected")
	}
}

func TestAllowedHTTPPort(t *testing.T) {
	tests := []struct {
		host string
		port string
		want bool
	}{
		{host: "example.com", port: "80", want: true},
		{host: "example.com", port: "", want: true},
		{host: "example.com", port: "8080", want: false},
		{host: "localhost", port: "8080", want: true},
		{host: "127.0.0.1", port: "8080", want: true},
		{host: "localhost", port: "8081", want: false},
	}
	for _, test := range tests {
		if got := allowedHTTPPort(test.host, test.port); got != test.want {
			t.Errorf("allowedHTTPPort(%q, %q) = %t, want %t", test.host, test.port, got, test.want)
		}
	}
}
