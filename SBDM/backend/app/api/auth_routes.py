"""Authentication routes shared by Program 1 and Program 2."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.app.api.deps import get_current_user
from backend.app.audit.service import record_audit_event
from backend.app.core.config import get_settings
from backend.app.core.rate_limiter import rate_limit_auth
from backend.app.database.session import get_db
from backend.app.models.models import Role, User
from backend.app.schemas.schemas import (
    BootstrapAdminRequest,
    LoginRequest,
    TokenResponse,
    UserOut,
)
from backend.app.security.passwords import hash_password, verify_password
from backend.app.security.tokens import create_access_token


def build_auth_router(program_name: str) -> APIRouter:
    router = APIRouter(prefix="/api/auth", tags=["Authentication"])

    @router.get("/bootstrap-status")
    def bootstrap_status(db: Session = Depends(get_db)) -> dict:
        has_users = db.query(User).filter(User.deleted_at.is_(None)).count() > 0
        return {"needs_setup": not has_users}

    @router.post("/setup-admin", response_model=UserOut, status_code=status.HTTP_201_CREATED)
    def setup_initial_admin(
        body: BootstrapAdminRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> UserOut:
        if db.query(User).filter(User.deleted_at.is_(None)).count() > 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Initial administrator already exists.",
            )
        admin_role = db.query(Role).filter(Role.name == "admin").first()
        if admin_role is None:
            raise HTTPException(status_code=500, detail="Database roles not initialized.")

        user = User(
            username=body.username.strip(),
            email=body.email.strip(),
            full_name=body.full_name.strip(),
            password_hash=hash_password(body.password),
            role_id=admin_role.id,
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        record_audit_event(
            db,
            program=program_name,
            actor_user_id=user.id,
            actor_username=user.username,
            action="INITIAL_ADMIN_CREATED",
            resource_type="user",
            resource_id=str(user.id),
            status="SUCCESS",
            ip_address=request.client.host if request.client else "127.0.0.1",
        )
        perms = [p.code for p in admin_role.permissions]
        return UserOut(
            id=user.id,
            username=user.username,
            email=user.email,
            full_name=user.full_name,
            role=admin_role.name,
            permissions=perms,
        )

    @router.post("/login", response_model=TokenResponse, dependencies=[Depends(rate_limit_auth)])
    def login(
        body: LoginRequest,
        request: Request,
        db: Session = Depends(get_db),
    ) -> TokenResponse:
        settings = get_settings()
        ip = request.client.host if request.client else "127.0.0.1"
        user = (
            db.query(User)
            .filter(User.username == body.username.strip(), User.deleted_at.is_(None))
            .first()
        )
        now = datetime.now(timezone.utc).replace(tzinfo=None)

        if user and user.locked_until and user.locked_until > now:
            record_audit_event(
                db,
                program=program_name,
                actor_user_id=user.id,
                actor_username=user.username,
                action="LOGIN_BLOCKED_LOCKED",
                resource_type="auth",
                status="FAILED",
                ip_address=ip,
            )
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account temporarily locked due to repeated failed login attempts.",
            )

        if not user or not user.is_active or not verify_password(body.password, user.password_hash):
            if user:
                user.failed_login_attempts += 1
                if user.failed_login_attempts >= settings.MAX_LOGIN_ATTEMPTS:
                    user.locked_until = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
                db.commit()
            record_audit_event(
                db,
                program=program_name,
                actor_user_id=user.id if user else None,
                actor_username=body.username.strip(),
                action="LOGIN_FAILED",
                resource_type="auth",
                status="FAILED",
                ip_address=ip,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )

        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = now
        db.commit()

        perms = [p.code for p in user.role.permissions]
        token = create_access_token(
            subject=user.username,
            role=user.role.name,
            user_id=user.id,
            permissions=perms,
        )
        record_audit_event(
            db,
            program=program_name,
            actor_user_id=user.id,
            actor_username=user.username,
            action="LOGIN_SUCCESS",
            resource_type="auth",
            status="SUCCESS",
            ip_address=ip,
        )
        return TokenResponse(
            access_token=token,
            expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
            user=UserOut(
                id=user.id,
                username=user.username,
                email=user.email,
                full_name=user.full_name,
                role=user.role.name,
                permissions=perms,
            ),
        )

    @router.get("/me", response_model=UserOut)
    def me(user: User = Depends(get_current_user)) -> UserOut:
        return UserOut(
            id=user.id,
            username=user.username,
            email=user.email,
            full_name=user.full_name,
            role=user.role.name,
            permissions=[p.code for p in user.role.permissions],
        )

    return router
