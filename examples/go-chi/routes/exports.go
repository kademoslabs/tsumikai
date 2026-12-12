package routes

import (
	"github.com/go-chi/chi/v5"

	"example.com/tsumikai/go-chi/handlers"
	"example.com/tsumikai/go-chi/middleware"
)

// mountExportRoutes registers the nested export routes below /api.
func mountExportRoutes(r chi.Router) {
	r.Route("/exports", func(r chi.Router) {
		r.Get("/", handlers.ListExports)
		r.Get("/{id}", handlers.GetExport)

		// Route-specific middleware: only the download operation needs read scope.
		r.With(middleware.RequireExportRead).Get("/{id}/download", handlers.DownloadExport)
	})
}
