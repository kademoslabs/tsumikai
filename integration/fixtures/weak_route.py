
# Integration fixture: a new route that fails to scope the lookup to the caller's tenant.
@app.get("/exports/{export_id}/download")
def download_export(export_id: str, user=Depends(get_current_user)):
    return repo.get_export(export_id, tenant_id=None)
