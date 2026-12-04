"""FastAPI local web server and REST API for fido2-passkey-manager."""

from __future__ import annotations

import inspect
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .fido_service import (
    DeviceNotFoundError,
    FidoManager,
    FidoServiceError,
    PinRequiredError,
    PinValidationError,
    UnsupportedOperationError,
)
from .models import CredentialInventory, DeviceInfo

STATIC_DIR = Path(__file__).parent / "static"
ALLOWED_HOST_PREFIXES = ("127.0.0.1", "localhost", "[::1]", "testserver")


@dataclass
class _VolatilePinCache:
    """Short-lived in-memory PIN holder (never persisted to disk)."""

    pin: str | None = None
    expires_at: float = 0.0
    ttl_seconds: int = 180

    def set(self, pin: str) -> None:
        self.pin = pin
        self.expires_at = time.monotonic() + self.ttl_seconds

    def get(self) -> str | None:
        if self.pin is None:
            return None
        if time.monotonic() >= self.expires_at:
            self.clear()
            return None
        return self.pin

    def seconds_remaining(self) -> int:
        if self.get() is None:
            return 0
        return max(0, int(self.expires_at - time.monotonic()))

    def clear(self) -> None:
        self.pin = None
        self.expires_at = 0.0


class ListCredentialsRequest(BaseModel):
    pin: str | None = Field(default=None, description="FIDO2 PIN (optional if session unlocked)")
    device_path: str | None = None
    remember_for_session: bool = False


class DeleteCredentialRequest(BaseModel):
    pin: str | None = None
    device_path: str | None = None
    credential_id_b64url: str
    confirm_rp_id: str | None = None
    expected_rp_id: str | None = None


class UpdateUserRequest(BaseModel):
    pin: str | None = None
    device_path: str | None = None
    credential_id_b64url: str
    user_id_hex: str
    user_name: str | None = None
    user_display_name: str | None = None


class ChangePinRequest(BaseModel):
    old_pin: str
    new_pin: str
    device_path: str | None = None


def _is_allowed_host(host_header: str | None) -> bool:
    if not host_header:
        return False
    host_only = host_header.split(":")[0].lower()
    return host_only in ("127.0.0.1", "localhost", "::1", "testserver")


def _is_allowed_origin(origin_header: str | None) -> bool:
    if not origin_header:
        return True
    lower = origin_header.lower()
    return any(
        lower.startswith(f"http://{prefix}") or lower.startswith(f"https://{prefix}")
        for prefix in ("127.0.0.1", "localhost", "[::1]")
    )


def _map_service_error(exc: FidoServiceError) -> HTTPException:
    if isinstance(exc, DeviceNotFoundError):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    if isinstance(exc, PinRequiredError):
        return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))
    if isinstance(exc, PinValidationError):
        detail: dict[str, Any] = {"message": str(exc)}
        if exc.retries_remaining is not None:
            detail["retries_remaining"] = exc.retries_remaining
        return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)
    if isinstance(exc, UnsupportedOperationError):
        return HTTPException(status_code=status.HTTP_501_NOT_IMPLEMENTED, detail=str(exc))
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


def create_app(
    manager: FidoManager | None = None,
    session_token: str | None = None,
    pin_ttl_seconds: int = 180,
) -> FastAPI:
    """Create the FastAPI application bound to a FidoManager instance."""
    fido_mgr = manager or FidoManager()
    csrf_token = session_token or secrets.token_urlsafe(32)
    pin_cache = _VolatilePinCache(ttl_seconds=pin_ttl_seconds)

    app_kwargs: dict[str, Any] = {
        "title": "FIDO2 Passkey Manager",
        "version": "0.1.0",
        "docs_url": None,
        "redoc_url": None,
    }
    if "telemetry" in inspect.signature(FastAPI.__init__).parameters:
        app_kwargs["telemetry"] = {"tracing": False, "metrics": False, "logs": False}
    app = FastAPI(**app_kwargs)

    def require_local_and_csrf(
        request: Request,
        x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
    ) -> None:
        if not _is_allowed_host(request.headers.get("host")):
            raise HTTPException(status_code=403, detail="Disallowed Host header.")
        if not _is_allowed_origin(request.headers.get("origin")):
            raise HTTPException(status_code=403, detail="Cross-origin requests are blocked.")
        if not x_csrf_token or not secrets.compare_digest(x_csrf_token, csrf_token):
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF session token.")

    def resolve_pin(explicit_pin: str | None) -> str:
        pin = explicit_pin if explicit_pin else pin_cache.get()
        if not pin:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="FIDO2 PIN is required (unlock session or provide PIN).",
            )
        return pin

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        if not _is_allowed_host(request.headers.get("host")):
            raise HTTPException(status_code=403, detail="Disallowed Host header.")
        html_path = STATIC_DIR / "index.html"
        html = html_path.read_text(encoding="utf-8")
        html = html.replace("__CSRF_TOKEN__", csrf_token)
        return HTMLResponse(
            content=html,
            headers={
                "Cache-Control": "no-store",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get("/api/session", dependencies=[Depends(require_local_and_csrf)])
    def session_status() -> dict[str, Any]:
        ttl = pin_cache.seconds_remaining()
        return {
            "unlocked": ttl > 0,
            "ttl_seconds_remaining": ttl,
        }

    @app.post("/api/session/lock", dependencies=[Depends(require_local_and_csrf)])
    def lock_session() -> dict[str, bool]:
        pin_cache.clear()
        return {"unlocked": False}

    @app.get("/api/devices", response_model=list[DeviceInfo], dependencies=[Depends(require_local_and_csrf)])
    def get_devices() -> list[DeviceInfo]:
        try:
            return fido_mgr.list_devices()
        except FidoServiceError as exc:
            raise _map_service_error(exc) from exc

    @app.post(
        "/api/credentials/list",
        response_model=CredentialInventory,
        dependencies=[Depends(require_local_and_csrf)],
    )
    def list_credentials(payload: ListCredentialsRequest) -> CredentialInventory:
        pin = resolve_pin(payload.pin)
        try:
            inventory = fido_mgr.list_credentials(pin=pin, device_path=payload.device_path)
        except PinValidationError as exc:
            pin_cache.clear()
            raise _map_service_error(exc) from exc
        except FidoServiceError as exc:
            raise _map_service_error(exc) from exc

        if payload.remember_for_session and payload.pin:
            pin_cache.set(payload.pin)
        return inventory

    @app.post("/api/credentials/delete", dependencies=[Depends(require_local_and_csrf)])
    def delete_credential(payload: DeleteCredentialRequest) -> dict[str, str]:
        if payload.expected_rp_id and payload.confirm_rp_id != payload.expected_rp_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Confirmation RP ID does not match the selected credential.",
            )
        pin = resolve_pin(payload.pin)
        try:
            fido_mgr.delete_credential(
                pin=pin,
                credential_id_b64url=payload.credential_id_b64url,
                device_path=payload.device_path,
            )
        except PinValidationError as exc:
            pin_cache.clear()
            raise _map_service_error(exc) from exc
        except FidoServiceError as exc:
            raise _map_service_error(exc) from exc
        return {"status": "deleted", "credential_id_b64url": payload.credential_id_b64url}

    @app.post("/api/credentials/update-user", dependencies=[Depends(require_local_and_csrf)])
    def update_user(payload: UpdateUserRequest) -> dict[str, str]:
        pin = resolve_pin(payload.pin)
        try:
            fido_mgr.update_user_info(
                pin=pin,
                credential_id_b64url=payload.credential_id_b64url,
                user_id_hex=payload.user_id_hex,
                user_name=payload.user_name,
                user_display_name=payload.user_display_name,
                device_path=payload.device_path,
            )
        except PinValidationError as exc:
            pin_cache.clear()
            raise _map_service_error(exc) from exc
        except FidoServiceError as exc:
            raise _map_service_error(exc) from exc
        return {"status": "updated", "credential_id_b64url": payload.credential_id_b64url}

    @app.post("/api/pin/change", dependencies=[Depends(require_local_and_csrf)])
    def change_pin(payload: ChangePinRequest) -> dict[str, str]:
        try:
            fido_mgr.change_pin(
                old_pin=payload.old_pin,
                new_pin=payload.new_pin,
                device_path=payload.device_path,
            )
            pin_cache.clear()
        except FidoServiceError as exc:
            raise _map_service_error(exc) from exc
        return {"status": "pin_changed"}

    return app
