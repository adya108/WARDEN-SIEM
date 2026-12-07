"""Real-Time SOC Event Publisher (Bridges sync FastAPI routes and async WebSockets)."""

import asyncio
from typing import Any, Dict, Optional, Set
import uuid
import anyio

from app.services.websocket_manager import ws_manager


def publish_soc_event(
    event_type: str,
    payload: Dict[str, Any],
    notification_id: Optional[str] = None,
    allowed_roles: Optional[Set[str]] = None,
) -> None:
    """Safely schedule a WebSocket broadcast from sync or async FastAPI handlers."""
    nid = notification_id or f"{event_type}:{uuid.uuid4().hex[:10]}"
    try:
        anyio.from_thread.run(
            ws_manager.broadcast,
            event_type,
            payload,
            nid,
            allowed_roles,
        )
    except RuntimeError:
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(ws_manager.broadcast(event_type, payload, nid, allowed_roles))
        except RuntimeError:
            # No active event loop (e.g., unit test seeding outside request)
            pass
