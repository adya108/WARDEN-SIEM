"""Authentication, password hashing, JWT tokens, RBAC, and audit logging."""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Callable, Deque, Dict, Optional
import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import AuditLog, User

settings = get_settings()
security_scheme = HTTPBearer(auto_error=False)

# Thread-safe in-memory sliding-window login rate limiter
_FAILED_LOGINS: Dict[str, Deque[datetime]] = defaultdict(deque)
_RATE_LOCK = Lock()


def _rate_key(username: str, ip_address: str) -> str:
    return f"{username.strip().lower()}::{ip_address}"


def check_login_rate_limit(username: str, ip_address: str) -> Optional[int]:
    """Return retry-after seconds if rate limit exceeded, else None."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS)
    key = _rate_key(username, ip_address)
    with _RATE_LOCK:
        attempts = _FAILED_LOGINS[key]
        while attempts and attempts[0] < cutoff:
            attempts.popleft()
        if len(attempts) >= settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS:
            retry_after = int((attempts[0] + timedelta(seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS) - now).total_seconds())
            return max(retry_after, 1)
    return None


def record_failed_login_attempt(username: str, ip_address: str) -> int:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS)
    key = _rate_key(username, ip_address)
    with _RATE_LOCK:
        attempts = _FAILED_LOGINS[key]
        while attempts and attempts[0] < cutoff:
            attempts.popleft()
        attempts.append(now)
        return len(attempts)


def reset_login_rate_limit(username: str, ip_address: str) -> None:
    key = _rate_key(username, ip_address)
    with _RATE_LOCK:
        _FAILED_LOGINS.pop(key, None)


def clear_all_rate_limits() -> None:
    with _RATE_LOCK:
        _FAILED_LOGINS.clear()


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt with a fresh salt."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Constant-time verification of a plaintext password against a bcrypt hash."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except Exception:
        return False


def create_access_token(user: User, expires_delta: Optional[timedelta] = None) -> str:
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    payload = {
        "sub": user.username,
        "uid": user.id,
        "role": user.role,
        "type": "access",
        "iat": now,
        "exp": expire,
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def create_refresh_token(user: User, expires_delta: Optional[timedelta] = None) -> str:
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.REFRESH_TOKEN_EXPIRE_MINUTES))
    payload = {
        "sub": user.username,
        "uid": user.id,
        "type": "refresh",
        "iat": now,
        "exp": expire,
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def verify_refresh_token(token: str, db: Session) -> User:
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
        if payload.get("type") != "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token type")
        username: Optional[str] = payload.get("sub")
        if not username:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token subject")
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

    user = db.query(User).filter(User.username == username).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account inactive or missing")
    return user


def record_audit_log(
    db: Session,
    username: str,
    role: str,
    action: str,
    resource_type: str,
    details: str,
    resource_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    log_status: str = "success",
) -> None:
    """Persist an immutable audit log entry for security accountability."""
    entry = AuditLog(
        username=username,
        role=role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
        ip_address=ip_address,
        status=log_status,
    )
    db.add(entry)
    db.commit()


def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
        if payload.get("type") == "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token cannot be used for API access")
        username: Optional[str] = payload.get("sub")
        if not username:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token subject")
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token")

    user = db.query(User).filter(User.username == username).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account inactive or missing")
    return user


def require_roles(*allowed_roles: str) -> Callable:
    """Role-Based Access Control (RBAC) FastAPI dependency factory."""

    def role_checker(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if current_user.role not in allowed_roles:
            client_ip = request.client.host if request.client else "unknown"
            record_audit_log(
                db=db,
                username=current_user.username,
                role=current_user.role,
                action="RBAC_ACCESS_DENIED",
                resource_type="api_endpoint",
                resource_id=str(request.url.path),
                details=f"Role '{current_user.role}' attempted restricted action requiring {allowed_roles}",
                ip_address=client_ip,
                log_status="denied",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {', '.join(allowed_roles)}",
            )
        return current_user

    return role_checker
