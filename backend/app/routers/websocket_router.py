"""Real-Time SOC WebSocket Router (Module D)."""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.config import get_settings
from app.database import get_db
from app.models import User
from app.services.websocket_manager import ws_manager

router = APIRouter(tags=["Real-Time SOC"])


@router.websocket("/api/ws/soc")
async def soc_websocket_endpoint(
    websocket: WebSocket,
    token: str = Query(default=""),
    db: Session = Depends(get_db),
):
    user = ws_manager.authenticate_token(token, db)
    if not user:
        await websocket.close(code=4401, reason="Authentication failed")
        return

    cfg = get_settings()
    client = await ws_manager.connect(websocket, user)
    try:
        await websocket.send_json({
            "event": "connection.established",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": {
                "username": user.username,
                "role": user.role,
                "mode": "splunk_live" if cfg.splunk_configured else "simulated_demo",
                "connected_analysts": len(ws_manager.connections),
                "last_splunk_sync_at": ws_manager.last_splunk_sync_at,
            },
        })
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({
                    "event": "pong",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
    except WebSocketDisconnect:
        ws_manager.disconnect(client)
    except Exception:
        ws_manager.disconnect(client)


@router.get("/api/realtime/status")
def get_realtime_status(current_user: User = Depends(get_current_user)):
    cfg = get_settings()
    return {
        "connected_analysts": len(ws_manager.connections),
        "analysts": ws_manager.connected_summary() if current_user.role in ("admin", "soc_analyst") else [],
        "mode": "splunk_live" if cfg.splunk_configured else "simulated_demo",
        "last_splunk_sync_at": ws_manager.last_splunk_sync_at,
    }
