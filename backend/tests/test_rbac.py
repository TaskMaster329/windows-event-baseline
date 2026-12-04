from app.services.rbac import has_permission, permissions_for, roles_catalog


def test_analyst_cannot_apply_updates_or_manage_members():
    assert has_permission("analyst", "upload.run")
    assert has_permission("analyst", "hosts.read")
    assert not has_permission("analyst", "updates.apply")
    assert not has_permission("analyst", "org.members.write")
    assert not has_permission("analyst", "audit.read")


def test_admin_and_owner_permissions():
    assert has_permission("admin", "org.members.write")
    assert has_permission("admin", "updates.apply")
    assert has_permission("owner", "org.create")
    assert not has_permission("owner", "users.manage")
    assert has_permission("owner", "users.manage", is_superadmin=True)


def test_roles_catalog_covers_three_roles():
    roles = {item["id"] for item in roles_catalog()}
    assert roles == {"analyst", "admin", "owner"}
    assert "hosts.read" in permissions_for("analyst")
