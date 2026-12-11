package handlers

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"example.com/tsumikai/go-chi/middleware"
)

// Synthetic in-memory data, so the fixture has no external dependencies.
var exports = []map[string]string{
	{"id": "exp_001", "dataset": "orders"},
	{"id": "exp_002", "dataset": "invoices"},
}

func ListExports(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"exports": exports,
		"subject": middleware.Subject(r.Context()),
	})
}

func GetExport(w http.ResponseWriter, r *http.Request) {
	export, ok := findExport(chi.URLParam(r, "id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, export)
}

func DownloadExport(w http.ResponseWriter, r *http.Request) {
	export, ok := findExport(chi.URLParam(r, "id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"download": "/downloads/" + export["id"] + ".csv",
		"subject":  middleware.Subject(r.Context()),
	})
}

func findExport(id string) (map[string]string, bool) {
	for _, export := range exports {
		if export["id"] == id {
			return export, true
		}
	}
	return nil, false
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
