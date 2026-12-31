"""The live telemetry socket.

One connection carries every topic. Server-to-client only — commands go over REST — so
the client needs no request/response correlation, just a topic switch.
"""

import asyncio
import contextlib

import structlog
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from ..cloud_access import authorized, cloud_mode, is_https_request, ws_origin_allowed
from ..config import default_data_dir
from ..realtime import TOPIC_SESSION
from ..state import AppState

log = structlog.get_logger(__name__)

router = APIRouter(tags=["realtime"])

HEARTBEAT_SECONDS = 25.0


@router.websocket("/ws")
async def telemetry(websocket: WebSocket) -> None:
    state: AppState | None = getattr(websocket.app.state, "harness", None)
    data_dir = state.settings.data_dir if state is not None else default_data_dir()
    if cloud_mode() and not is_https_request(websocket.headers, websocket.url.scheme):
        await websocket.close(code=1008)
        return
    if not authorized(websocket.headers, cookies=websocket.cookies, data_dir=data_dir):
        await websocket.close(code=1008)
        return
    if not ws_origin_allowed(websocket.headers, websocket.url.scheme):
        await websocket.close(code=1008)
        return
    if state is None:
        await websocket.close(code=1011)
        return
    await state.hub.connect(websocket)

    try:
        await websocket.send_json({"topic": TOPIC_SESSION, "payload": state.auth.session.to_dict()})

        while True:
            try:
                await asyncio.wait_for(websocket.receive_text(), timeout=HEARTBEAT_SECONDS)
            except TimeoutError:
                await websocket.send_json({"topic": "ping", "payload": None})
    except WebSocketDisconnect:
        pass
    except Exception:
        log.debug("ws.closed_unexpectedly", exc_info=True)
    finally:
        state.hub.disconnect(websocket)
        with contextlib.suppress(Exception):
            await websocket.close()
