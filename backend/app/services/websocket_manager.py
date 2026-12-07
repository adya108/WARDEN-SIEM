"""Authenticated WebSocket Connection Manager with RBAC Filtering & Deduplication."""

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Set
import jwt
from fastapi import WebSocket
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import User


@dataclass
class ConnectedAnalyst:
    websocket: WebSocket
    username: str
    role: str
    connected_at: str
    recent_event_ids: Deque[str] = field(default_factory=lambda: deque(maxlen=200))


class WebSocketManager:
    """Manages authenticated SOC WebSocket connections and RBAC-scoped broadcasts."""

    def __init__(self) -> None:
        self.connections: List[ConnectedAnalyst] = []
        self.last_splunk_sync_at: Optional[str] = None

    def authenticate_token(self, token: Optional[str], db: Session) -> Optional[User]:
        if not token:
            return None
        settings = get_settings()
        try:
            payload = jwt.decode(
                token,
                settings.JWT_SECRET_KEY,
                algorithms=[settings.JWT_ALGORITHM],
            )
            if payload.get("type") == "refresh":
                return None
            username = payload.get("sub")
            if not username:
                return None
        except jwt.InvalidTokenError:
            return None

        user = db.query(User).filter(User.username == username).first()
        if not user or not user.is_active:
            return None
        return user

    async def connect(self, websocket: WebSocket, user: User) -> ConnectedAnalyst:
        await websocket.accept()
        client = ConnectedAnalyst(
            websocket=websocket,
            username=user.username,
            role=user.role,
            connected_at=datetime.now(timezone.utc).isoformat(),
        )
        self.connections.append(client)
        return client

    def disconnect(self, client: ConnectedAnalyst) -> None:
        if client in self.connections:
            self.connections.remove(client)

    def connected_summary(self) -> List[Dict[str, str]]:
        return [
            {
                "username": c.username,
                "role": c.role,
                "connected_at": c.connected_at,
            }
            for c in self.connections
        ]

    @staticmethod
    def _sanitize_for_role(event_type: str, payload: Dict[str, Any], role: str) -> Dict[str, Any]:
        """Prevent exposing sensitive command lines or raw host secrets to viewer accounts."""
        if role in ("admin", "soc_analyst"):
            return payload
        sanitized = dict(payload)
        if "command_line" in sanitized:
            sanitized["command_line"] = "[REDACTED FOR VIEWER ROLE]"
        if "raw_log" in sanitized:
            sanitized["raw_log"] = "[REDACTED]"
        return sanitized

    async def broadcast(
        self,
        event_type: str,
        payload: Dict[str, Any],
        notification_id: Optional[str] = None,
        allowed_roles: Optional[Set[str]] = None,
    ) -> int:
        if not self.connections:
            return 0

        if event_type == "splunk.sync_completed":
            self.last_splunk_sync_at = datetime.now(timezone.utc).isoformat()

        delivered = 0
        stale: List[ConnectedAnalyst] = []
        ts = datetime.now(timezone.utc).isoformat()

        for conn in list(self.connections):
            if allowed_roles and conn.role not in allowed_roles:
                continue
            if notification_id and notification_id in conn.recent_event_ids:
                continue

            scoped_payload = self._sanitize_for_role(event_type, payload, conn.role)
            message = {
                "event": event_type,
                "notification_id": notification_id,
                "timestamp": ts,
                "data": scoped_payload,
            }
            try:
                await conn.websocket.send_json(message)
                if notification_id:
                    conn.recent_event_ids.append(notification_id)
                delivered += 1
            except Exception:
                stale.append(conn)

        for conn in stale:
            self.disconnect(conn)

        return delivered


ws_manager = WebSocketManager()
