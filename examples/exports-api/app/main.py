"""Example multi-tenant export service (illustrative; used by tsumikai's tests and README)."""
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from . import repo
from .audit import audit_log
from .auth import get_current_user, require_role, tenant_scope
from .limits import limiter

app = FastAPI()


class ExportRequest(BaseModel):
    dataset: str


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/exports/{export_id}")
def get_export(export_id: str, user=Depends(get_current_user), tenant=Depends(tenant_scope)):
    export = repo.get_export(export_id, tenant_id=tenant.id)
    if export is None:
        raise HTTPException(status_code=404)
    return export


@app.post("/exports")
@limiter.limit("5/minute")
def create_export(body: ExportRequest, user=Depends(get_current_user), tenant=Depends(tenant_scope)):
    export = repo.create_export(body.dataset, tenant_id=tenant.id)
    audit_log(actor=user.id, action="create_export", target=export.id)
    return export


@app.delete("/admin/tenants/{tenant_id}")
def delete_tenant(tenant_id: str, user=Depends(require_role("admin"))):
    repo.delete_tenant(tenant_id)
    audit_log(actor=user.id, action="delete_tenant", target=tenant_id)
    return {"deleted": tenant_id}
