from fastapi import Depends, Header, HTTPException

from . import repo


def get_current_user(authorization: str = Header(...)):
    user = repo.user_for_token(authorization.removeprefix("Bearer "))
    if user is None:
        raise HTTPException(status_code=401)
    return user


def tenant_scope(user=Depends(get_current_user)):
    """The tenant the caller is acting in. It comes from the caller's session, never from the request."""
    return repo.tenant_for_user(user.id)


def require_role(role: str):
    def check(user=Depends(get_current_user)):
        if role not in user.roles:
            raise HTTPException(status_code=403)
        return user
    return check
