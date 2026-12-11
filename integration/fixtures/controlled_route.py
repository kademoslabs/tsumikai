
# Integration fixture: the route applies the tenant control but its bound test will be skipped.
@app.get("/exports/{export_id}/download")
def download_export(export_id: str, user=Depends(get_current_user), tenant=Depends(tenant_scope)):
    return repo.get_export(export_id, tenant_id=tenant.id)
