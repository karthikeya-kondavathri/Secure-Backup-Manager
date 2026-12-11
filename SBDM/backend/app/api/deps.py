"""FastAPI Authentication & RBAC Dependencies."""

from __future__ import annotations

from typing import Callable, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.database.session import get_db
from backend.app.models.models import Role, User
from backend.app.security.tokens import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    try:
        payload = decode_access_token(credentials.credentials)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session token.",
        )

    user_id = payload.get("uid")
    user = (
        db.query(User)
        .filter(User.id == user_id, User.is_active.is_(True), User.deleted_at.is_(None))
        .first()
    )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or inactive.",
        )
    return user


def require_permission(perm_code: str) -> Callable[[User], User]:
    def _checker(user: User = Depends(get_current_user)) -> User:
        user_perms = {p.code for p in user.role.permissions} if user.role else set()
        if perm_code not in user_perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {perm_code}",
            )
        return user

    return _checker


def get_ingestion_operator(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Optional[User]:
    """For Program 1: allows direct no-login operation when INGESTION_NO_LOGIN=true,
    while still resolving an operator user for audit logging.
    """
    settings = get_settings()
    if credentials and credentials.credentials:
        return get_current_user(credentials=credentials, db=db)
    if not settings.INGESTION_NO_LOGIN:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    user = (
        db.query(User)
        .filter(User.is_active.is_(True), User.deleted_at.is_(None))
        .order_by(User.id.asc())
        .first()
    )
    return user
