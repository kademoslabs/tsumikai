"""Users, invitations and membership."""
import logging
import secrets
import time

from fastapi import HTTPException

from . import repo

log = logging.getLogger("desk.accounts")
INVITE_TTL_SECONDS = 72 * 3600
INVITABLE_ROLES = ("member", "billing_admin")


def public_view(user) -> dict:
    """What a user may see about themselves. Never the password hash or the API key."""
    return {"id": user.id, "email": user.email, "display_name": user.display_name,
            "locale": user.locale, "timezone": user.timezone, "roles": list(user.roles)}


def create_invite(tenant_id: str, email: str, role: str, invited_by: str):
    if role not in INVITABLE_ROLES:
        raise HTTPException(status_code=422, detail="that role cannot be granted by invitation")
    token = secrets.token_urlsafe(32)
    invite = repo.save_invite(tenant_id=tenant_id, email=email.lower(), role=role, token=token,
                              invited_by=invited_by, expires_at=time.time() + INVITE_TTL_SECONDS)
    log.info("invite %s created for tenant %s", invite.id, tenant_id)
    return invite


def accept_invite(token: str, user):
    invite = repo.invite_for_token(token)
    if invite is None or invite.used_at is not None:
        raise HTTPException(status_code=404)
    if invite.expires_at < time.time():
        raise HTTPException(status_code=410, detail="invitation expired")
    if invite.email != user.email.lower():
        raise HTTPException(status_code=403, detail="invitation was issued to another address")
    repo.mark_invite_used(invite.id, used_by=user.id)
    return repo.add_membership(user.id, invite.tenant_id, invite.role)
