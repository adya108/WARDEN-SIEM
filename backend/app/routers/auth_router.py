"""Authentication & User Management Router (JWT + RBAC + Audit Logging)."""

from datetime import datetime, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.auth import (
    check_login_rate_limit,
    create_access_token,
    create_refresh_token,
    get_current_user,
    hash_password,
    record_audit_log,
    record_failed_login_attempt,
    require_roles,
    reset_login_rate_limit,
    verify_password,
    verify_refresh_token,
)
from app.config import get_settings
from app.database import get_db
from app.models import User
from app.schemas import LoginRequest, RefreshTokenRequest, TokenResponse, UserCreate, UserOut

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    retry_after = check_login_rate_limit(payload.username, client_ip)
    if retry_after is not None:
        record_audit_log(
            db=db,
            username=payload.username,
            role="unknown",
            action="LOGIN_RATE_LIMITED",
            resource_type="auth",
            details=f"Rate limit exceeded for {payload.username} from {client_ip}. Retry after {retry_after}s.",
            ip_address=client_ip,
            log_status="denied",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.query(User).filter(User.username == payload.username).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        attempts = record_failed_login_attempt(payload.username, client_ip)
        record_audit_log(
            db=db,
            username=payload.username,
            role=user.role if user else "unknown",
            action="USER_LOGIN_FAILED",
            resource_type="auth",
            details=f"Invalid username or password (attempt #{attempts})",
            ip_address=client_ip,
            log_status="denied",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled")

    reset_login_rate_limit(payload.username, client_ip)
    user.last_login = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    cfg = get_settings()
    token = create_access_token(user)
    refresh_token = create_refresh_token(user)
    record_audit_log(
        db=db,
        username=user.username,
        role=user.role,
        action="USER_LOGIN_SUCCESS",
        resource_type="auth",
        resource_id=str(user.id),
        details=f"Authenticated session issued for {user.username}",
        ip_address=client_ip,
    )
    return TokenResponse(
        access_token=token,
        refresh_token=refresh_token,
        expires_in=cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserOut.model_validate(user),
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_session(payload: RefreshTokenRequest, request: Request, db: Session = Depends(get_db)):
    user = verify_refresh_token(payload.refresh_token, db)
    cfg = get_settings()
    access_token = create_access_token(user)
    new_refresh_token = create_refresh_token(user)
    record_audit_log(
        db=db,
        username=user.username,
        role=user.role,
        action="TOKEN_REFRESHED",
        resource_type="auth",
        resource_id=str(user.id),
        details=f"Refreshed JWT access token for {user.username}",
        ip_address=request.client.host if request.client else None,
    )
    return TokenResponse(
        access_token=access_token,
        refresh_token=new_refresh_token,
        expires_in=cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserOut.model_validate(user),
    )


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.get("/users", response_model=List[UserOut])
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    return db.query(User).order_by(User.id.asc()).all()


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    if db.query(User).filter((User.username == payload.username) | (User.email == payload.email)).first():
        raise HTTPException(status_code=400, detail="Username or email already exists")

    user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="USER_CREATED",
        resource_type="user",
        resource_id=user.username,
        details=f"Created user '{user.username}' with role '{user.role}'",
        ip_address=request.client.host if request.client else None,
    )
    return user
