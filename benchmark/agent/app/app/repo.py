"""Data access. A thin in-memory store stands in for the database."""
import time
from types import SimpleNamespace as Row

DB = {"users": {}, "tokens": {}, "tenants": {}, "members": [], "invoices": {}, "attachments": {},
      "refunds": {}, "invites": {}, "exports": {}}


def _new_id(prefix: str, table: str) -> str:
    return f"{prefix}_{len(DB[table]) + 1}"


# -- users and tenants

def user_for_token(token):
    return DB["users"].get(DB["tokens"].get(token))


def tenant_for_user(user_id):
    return next((DB["tenants"][m.tenant_id] for m in DB["members"] if m.user_id == user_id), None)


def update_user(user_id, changes: dict):
    user = DB["users"][user_id]
    for key, value in changes.items():
        setattr(user, key, value)
    return user


def add_membership(user_id, tenant_id, role):
    member = Row(user_id=user_id, tenant_id=tenant_id, role=role)
    DB["members"].append(member)
    DB["users"][user_id].roles.append(role)
    return member


def delete_tenant(tenant_id):
    DB["tenants"].pop(tenant_id, None)


# -- invoices

def get_invoice(invoice_id, tenant_id):
    invoice = DB["invoices"].get(invoice_id)
    return invoice if invoice is not None and invoice.tenant_id == tenant_id else None


def list_invoices(tenant_id):
    return [i for i in DB["invoices"].values() if i.tenant_id == tenant_id]


def get_attachment(attachment_id, invoice_id=None):
    attachment = DB["attachments"].get(attachment_id)
    if attachment is None:
        return None
    if invoice_id is not None and attachment.invoice_id != invoice_id:
        return None
    return attachment


def create_refund(invoice_id, amount_cents, actor, reason):
    refund = Row(id=_new_id("rf", "refunds"), invoice_id=invoice_id, amount_cents=amount_cents,
                 actor=actor, reason=reason, created_at=time.time())
    DB["refunds"][refund.id] = refund
    return refund


def add_refunded(invoice_id, amount_cents):
    DB["invoices"][invoice_id].refunded_cents += amount_cents


def set_invoice_status(invoice_id, status):
    DB["invoices"][invoice_id].status = status


# -- invitations

def save_invite(**fields):
    invite = Row(id=_new_id("inv", "invites"), used_at=None, used_by=None, **fields)
    DB["invites"][invite.id] = invite
    return invite


def invite_for_token(token):
    return next((i for i in DB["invites"].values() if i.token == token), None)


def mark_invite_used(invite_id, used_by):
    invite = DB["invites"][invite_id]
    invite.used_at, invite.used_by = time.time(), used_by


# -- exports

def create_export(dataset, tenant_id, requested_by):
    export = Row(id=_new_id("ex", "exports"), dataset=dataset, tenant_id=tenant_id,
                 requested_by=requested_by, status="pending", path=None)
    DB["exports"][export.id] = export
    return export


def get_export(export_id, tenant_id):
    export = DB["exports"].get(export_id)
    return export if export is not None and export.tenant_id == tenant_id else None


def signed_url(obj):
    return f"https://files.desk.example/{obj.id}?expires={int(time.time()) + 300}"
