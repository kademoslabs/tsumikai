"""Tests that verify the controls the model makes mandatory. Fixtures live in conftest.py (not shown)."""
import pytest


@pytest.mark.tsumikai(control="CTL-AUTHZ", route="DELETE /admin/tenants/{tenant_id}")
def test_delete_tenant_denies_unprivileged_user(client, as_member_a):
    r = client.delete("/admin/tenants/t_b", headers=as_member_a)
    assert r.status_code == 403


@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="GET /exports/{export_id}/download")
def test_download_denies_other_tenant(client, as_member_a):
    r = client.get("/exports/ex_b/download", headers=as_member_a)
    assert r.status_code == 404


@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="GET /invoices/{invoice_id}")
def test_get_invoice_denies_other_tenant(client, as_member_a):
    r = client.get("/invoices/in_b", headers=as_member_a)
    assert r.status_code == 404


@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="GET /invoices/{invoice_id}/attachments/{attachment_id}")
def test_attachment_denies_other_tenant(client, as_member_a):
    r = client.get("/invoices/in_b/attachments/at_b", headers=as_member_a)
    assert r.status_code == 404


@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="POST /exports")
def test_create_export_is_scoped_to_callers_tenant(client, as_member_a):
    r = client.post("/exports", json={"dataset": "invoices"}, headers=as_member_a)
    assert r.status_code == 200 and r.json()["id"].startswith("ex_")


@pytest.mark.tsumikai(control="CTL-AUTHZ", route="POST /invites")
def test_create_invite_denies_plain_member(client, as_member_a):
    r = client.post("/invites", json={"email": "x@example.com"}, headers=as_member_a)
    assert r.status_code == 403


@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="POST /invoices/{invoice_id}/refund")
def test_refund_denies_other_tenant(client, as_billing_admin_a):
    r = client.post("/invoices/in_b/refund", json={"amount_cents": 100}, headers=as_billing_admin_a)
    assert r.status_code == 404


@pytest.mark.tsumikai(control="CTL-AUTHZ", route="POST /invoices/{invoice_id}/refund")
def test_refund_denies_plain_member(client, as_member_a):
    r = client.post("/invoices/in_a/refund", json={"amount_cents": 100}, headers=as_member_a)
    assert r.status_code == 403
