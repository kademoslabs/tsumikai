import pytest


@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="GET /exports/{export_id}")
def test_get_export_denies_other_tenant(client, tenant_a_token, tenant_b_token, tenant_b_export):
    # the owner succeeds first, so a blanket denial or a broken fixture cannot pass this test
    own = client.get(f"/exports/{tenant_b_export.id}", headers={"Authorization": f"Bearer {tenant_b_token}"})
    assert own.status_code == 200 and own.json()["id"] == tenant_b_export.id
    r = client.get(f"/exports/{tenant_b_export.id}", headers={"Authorization": f"Bearer {tenant_a_token}"})
    assert r.status_code == 404
    assert tenant_b_export.id not in r.text


@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="POST /exports")
def test_create_export_is_scoped_to_callers_tenant(client, tenant_a_token, tenant_a):
    r = client.post("/exports", json={"dataset": "orders"}, headers={"Authorization": f"Bearer {tenant_a_token}"})
    assert r.json()["tenant_id"] == tenant_a.id


@pytest.mark.tsumikai(control="CTL-AUTHZ", route="DELETE /admin/tenants/{tenant_id}")
def test_delete_tenant_denies_unprivileged_user(client, tenant_a_token, tenant_a):
    r = client.delete(f"/admin/tenants/{tenant_a.id}", headers={"Authorization": f"Bearer {tenant_a_token}"})
    assert r.status_code == 403
