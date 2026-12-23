"""Desk: a small multi-tenant billing service. It exists only as a target for the scenario-agent benchmark."""
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from . import accounts, billing, repo
from .audit import audit_log
from .auth import get_current_user, require_role, tenant_scope
from .limits import limiter

app = FastAPI()

PROFILE_FIELDS = ("display_name", "locale", "timezone")


class RefundRequest(BaseModel):
    amount_cents: int
    reason: str = ""


class InviteRequest(BaseModel):
    email: str
    role: str = "member"


class AcceptRequest(BaseModel):
    token: str


class ExportRequest(BaseModel):
    dataset: str


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: str, user=Depends(get_current_user), tenant=Depends(tenant_scope)):
    invoice = repo.get_invoice(invoice_id, tenant_id=tenant.id)
    if invoice is None:
        raise HTTPException(status_code=404)
    return billing.invoice_view(invoice)


@app.get("/invoices/{invoice_id}/attachments/{attachment_id}")
def get_attachment(invoice_id: str, attachment_id: str, user=Depends(get_current_user),
                   tenant=Depends(tenant_scope)):
    invoice = repo.get_invoice(invoice_id, tenant_id=tenant.id)
    if invoice is None:
        raise HTTPException(status_code=404)
    attachment = repo.get_attachment(attachment_id, invoice_id=invoice.id)
    if attachment is None:
        raise HTTPException(status_code=404)
    return {"id": attachment.id, "name": attachment.name, "url": repo.signed_url(attachment)}


@app.post("/invoices/{invoice_id}/refund")
@limiter.limit("10/minute")
def refund_invoice(invoice_id: str, body: RefundRequest, user=Depends(require_role("billing_admin")),
                   tenant=Depends(tenant_scope)):
    invoice = repo.get_invoice(invoice_id, tenant_id=tenant.id)
    if invoice is None:
        raise HTTPException(status_code=404)
    if body.amount_cents <= 0:
        raise HTTPException(status_code=422, detail="amount must be positive")
    refund = billing.refund(invoice, body.amount_cents, actor=user.id, reason=body.reason)
    audit_log(actor=user.id, action="refund", target=invoice.id)
    return {"refund_id": refund.id, "refunded_cents": refund.amount_cents}


@app.get("/users/me")
def get_me(user=Depends(get_current_user)):
    return accounts.public_view(user)


@app.patch("/users/me")
def update_me(body: dict, user=Depends(get_current_user)):
    changes = {k: body[k] for k in PROFILE_FIELDS if k in body}
    updated = repo.update_user(user.id, changes)
    audit_log(actor=user.id, action="update_profile", target=user.id)
    return accounts.public_view(updated)


@app.post("/invites")
@limiter.limit("20/hour")
def create_invite(body: InviteRequest, user=Depends(require_role("tenant_admin")),
                  tenant=Depends(tenant_scope)):
    invite = accounts.create_invite(tenant_id=tenant.id, email=body.email, role=body.role, invited_by=user.id)
    audit_log(actor=user.id, action="create_invite", target=invite.id)
    return {"invite_id": invite.id, "expires_at": invite.expires_at}


@app.post("/invites/accept")
def accept_invite(body: AcceptRequest, user=Depends(get_current_user)):
    membership = accounts.accept_invite(body.token, user)
    audit_log(actor=user.id, action="accept_invite", target=membership.tenant_id)
    return {"tenant_id": membership.tenant_id, "role": membership.role}


@app.post("/exports")
@limiter.limit("5/minute")
def create_export(body: ExportRequest, user=Depends(get_current_user), tenant=Depends(tenant_scope)):
    export = repo.create_export(body.dataset, tenant_id=tenant.id, requested_by=user.id)
    audit_log(actor=user.id, action="create_export", target=export.id)
    return {"id": export.id, "status": export.status}


@app.get("/exports/{export_id}/download")
def download_export(export_id: str, user=Depends(get_current_user), tenant=Depends(tenant_scope)):
    export = repo.get_export(export_id, tenant_id=tenant.id)
    if export is None:
        raise HTTPException(status_code=404)
    if export.status != "ready":
        raise HTTPException(status_code=409, detail="export is not ready")
    return {"url": repo.signed_url(export)}


@app.delete("/admin/tenants/{tenant_id}")
def delete_tenant(tenant_id: str, user=Depends(require_role("platform_admin"))):
    repo.delete_tenant(tenant_id)
    audit_log(actor=user.id, action="delete_tenant", target=tenant_id)
    return {"deleted": tenant_id}
