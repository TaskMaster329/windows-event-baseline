from app.models import Organization, User
from app.services.auth import hash_password
from app.services.organizations import (
    create_organization,
    deactivate_organization,
    list_organizations_for_user,
    normalize_slug,
    update_organization,
    validate_slug,
)


def test_slug_normalization():
    assert normalize_slug(" Acme Corp ") == "acme-corp"
    assert validate_slug("acme-1") == "acme-1"


def test_organization_crud_and_stats(db):
    owner = User(
        email="org-owner@example.com",
        full_name="Owner",
        password_hash=hash_password("secret-password"),
        is_superadmin=False,
    )
    db.add(owner)
    db.flush()

    org = create_organization(db, name="Acme", slug="acme", owner=owner, description="Test tenant")
    db.commit()

    assert org.description == "Test tenant"
    assert org.is_active is True

    updated = update_organization(db, org.id, name="Acme SOC", description="Updated")
    db.commit()
    assert updated.name == "Acme SOC"
    assert updated.description == "Updated"

    rows = list_organizations_for_user(db, owner)
    assert len(rows) == 1
    assert rows[0]["slug"] == "acme"
    assert rows[0]["member_count"] == 1
    assert rows[0]["host_count"] == 0
    assert rows[0]["role"] == "owner"

    deactivate_organization(db, org.id)
    db.commit()
    refreshed = db.get(Organization, org.id)
    assert refreshed is not None
    assert refreshed.is_active is False
