package routes

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"example.com/tsumikai/go-chi/handlers"
	"example.com/tsumikai/go-chi/middleware"
)

// NewRouter wires the public probe and the protected API tree.
func NewRouter() http.Handler {
	r := chi.NewRouter()

	// A direct route outside the protected group.
	r.Get("/health", handlers.Health)

	// A router group shares authentication across everything mounted inside it.
	r.Group(func(r chi.Router) {
		r.Use(middleware.Authenticate)
		r.Route("/api", func(r chi.Router) {
			mountExportRoutes(r)
		})
	})

	return r
}
