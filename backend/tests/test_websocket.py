"""Module D Tests: WebSocket Authentication, RBAC Sanitization, and Real-Time Notifications."""

import asyncio
import pytest
from starlette.websockets import WebSocketDisconnect


def test_websocket_rejects_unauthenticated_and_refresh_tokens(client):
    # Unauthenticated connection rejected
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/api/ws/soc?token=invalid-token") as ws:
            ws.receive_json()

    # Refresh token rejected for WebSocket auth
    login_resp = client.post(
        "/api/auth/login",
        json={"username": "analyst", "password": "WardenAnalyst#2026"},
    )
    refresh_token = login_resp.json()["refresh_token"]
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/api/ws/soc?token={refresh_token}") as ws:
            ws.receive_json()


def test_websocket_auth_heartbeat_and_rbac_notification_delivery(client):
    analyst_token = client.post(
        "/api/auth/login",
        json={"username": "analyst", "password": "WardenAnalyst#2026"},
    ).json()["access_token"]
    viewer_token = client.post(
        "/api/auth/login",
        json={"username": "viewer", "password": "WardenViewer#2026"},
    ).json()["access_token"]

    with client.websocket_connect(f"/api/ws/soc?token={analyst_token}") as ws_analyst:
        hello = ws_analyst.receive_json()
        assert hello["event"] == "connection.established"
        assert hello["data"]["username"] == "analyst"

        ws_analyst.send_text("ping")
        pong = ws_analyst.receive_json()
        assert pong["event"] == "pong"

        with client.websocket_connect(f"/api/ws/soc?token={viewer_token}") as ws_viewer:
            v_hello = ws_viewer.receive_json()
            assert v_hello["data"]["role"] == "viewer"

            # Broadcast sensitive event directly through manager to verify RBAC redaction
            from app.services.websocket_manager import ws_manager

            asyncio.run(
                ws_manager.broadcast(
                    "security_event.created",
                    {
                        "event_uid": "EVT-WS-001",
                        "hostname": "WIN-WS-01",
                        "command_line": "powershell -enc SECRET",
                    },
                    notification_id="ws-test-001",
                )
            )
            a_msg = ws_analyst.receive_json()
            v_msg = ws_viewer.receive_json()
            assert a_msg["data"]["command_line"] == "powershell -enc SECRET"
            assert v_msg["data"]["command_line"] == "[REDACTED FOR VIEWER ROLE]"
