
@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="GET /exports/{export_id}/download")
def test_download_denies_other_tenant(client, tenant_a_token, tenant_b_export):
    own = client.get(f"/exports/{tenant_b_export.id}/download",
                     headers={"Authorization": f"Bearer {tenant_a_token}"})
    assert own.status_code == 404
