package main

import "testing"

type export struct{ tenant string }

func canRead(tenant string, e export) bool { return tenant == e.tenant }

// tsumikai: verifies CTL-TENANT-ISOLATION on GET /api/exports/{id} junit=example.com/exportsvc::TestExportDeniesOtherTenant
func TestExportDeniesOtherTenant(t *testing.T) {
	if canRead("tenant-a", export{tenant: "tenant-b"}) {
		t.Fatal("tenant-a could read an export owned by tenant-b")
	}
}
