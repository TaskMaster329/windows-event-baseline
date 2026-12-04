from app.models import OrgMembership, User
from app.services.auth import create_organization, create_user_with_memberships, hash_password, sync_user_memberships
from sqlalchemy import select


def test_sync_memberships_checkboxes(db, org_id):
    owner = db.scalar(select(User).where(User.email == "admin@weba.local"))
    assert owner is not None

    other = create_organization(db, "Second Org", "second-org", owner, description="")
    db.commit()

    user = create_user_with_memberships(
        db,
        email="multi@example.com",
        password="password123",
        memberships=[{"organization_id": org_id, "role": "analyst"}],
        allowed_org_ids=[org_id, other.id],
    )
    db.commit()
    assert len(user.memberships) == 1

    sync_user_memberships(
        db,
        user.id,
        [
            {"organization_id": org_id, "role": "admin"},
            {"organization_id": other.id, "role": "analyst"},
        ],
        allowed_org_ids=[org_id, other.id],
    )
    db.commit()
    memberships = list(db.scalars(select(OrgMembership).where(OrgMembership.user_id == user.id)).all())
    by_org = {item.organization_id: item.role for item in memberships}
    assert by_org[org_id] == "admin"
    assert by_org[other.id] == "analyst"

    # Uncheck second org
    sync_user_memberships(
        db,
        user.id,
        [{"organization_id": org_id, "role": "admin"}],
        allowed_org_ids=[org_id, other.id],
    )
    db.commit()
    memberships = list(db.scalars(select(OrgMembership).where(OrgMembership.user_id == user.id)).all())
    assert len(memberships) == 1
    assert memberships[0].organization_id == org_id
