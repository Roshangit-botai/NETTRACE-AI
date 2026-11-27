package public

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerServesDashboardAndClientRoutes(t *testing.T) {
	handler := Handler()
	for _, path := range []string{"/", "/devices"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s returned status %d", path, response.Code)
		}
		if !strings.Contains(response.Body.String(), `<div id="root">`) {
			t.Fatalf("GET %s did not return the dashboard document", path)
		}
	}
}

func TestHandlerDoesNotFallbackForMissingAssets(t *testing.T) {
	response := httptest.NewRecorder()
	Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/assets/missing.js", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing asset returned status %d", response.Code)
	}
}
