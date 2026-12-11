package routes_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"example.com/tsumikai/go-chi/routes"
)

func request(t *testing.T, method, target string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	routes.NewRouter().ServeHTTP(rec, req)
	return rec
}

func TestRouteInventoryAndMiddlewareBoundaries(t *testing.T) {
	auth := map[string]string{"Authorization": "Bearer synth-user"}
	read := map[string]string{
		"Authorization":  "Bearer synth-user",
		"X-Export-Scope": "read",
	}

	tests := []struct {
		name    string
		method  string
		target  string
		headers map[string]string
		status  int
	}{
		{"health is public", http.MethodGet, "/health", nil, http.StatusOK},
		{"list requires authentication", http.MethodGet, "/api/exports", nil, http.StatusUnauthorized},
		{"one export requires authentication", http.MethodGet, "/api/exports/exp_001", nil, http.StatusUnauthorized},
		{"download requires authentication", http.MethodGet, "/api/exports/exp_001/download", nil, http.StatusUnauthorized},
		{"list accepts an authenticated user", http.MethodGet, "/api/exports", auth, http.StatusOK},
		{"one export accepts an authenticated user", http.MethodGet, "/api/exports/exp_001", auth, http.StatusOK},
		{"download requires its route-specific scope", http.MethodGet, "/api/exports/exp_001/download", auth, http.StatusForbidden},
		{"download accepts authentication and read scope", http.MethodGet, "/api/exports/exp_001/download", read, http.StatusOK},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := request(t, tc.method, tc.target, tc.headers).Code; got != tc.status {
				t.Fatalf("%s %s: got status %d, want %d", tc.method, tc.target, got, tc.status)
			}
		})
	}
}
