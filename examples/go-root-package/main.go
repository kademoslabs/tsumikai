package main

// router is a stand-in for a real router. It keeps this example dependency-free,
// so the guide can be followed without downloading any Go modules.
type router struct{}

func (r *router) Group(prefix string, middleware ...any) *router { return &router{} }
func (r *router) GET(path string, handlers ...any)               {}

func AuthRequired() any { return nil }
func TenantScope() any  { return nil }
func getExport() any    { return nil }

func main() {
	r := &router{}
	api := r.Group("/api", AuthRequired())
	api.GET("/exports/:id", TenantScope(), getExport())
}
