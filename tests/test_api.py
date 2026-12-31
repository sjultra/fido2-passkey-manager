"""API and security boundary tests for the local FastAPI web server."""

from __future__ import annotations

from types import SimpleNamespace

from fastapi.testclient import TestClient
from fido2.hid import CAPABILITY

from fido2_passkey_manager.app import create_app
from fido2_passkey_manager.fido_service import FidoManager
from fido2_passkey_manager.models import b64url_encode
from test_fido_service import _FakeClientPin, _FakeCredMan, _FakeDevice, _make_fake_info


def _build_client(session_token: str = "test-csrf-token") -> TestClient:
    dev = _FakeDevice()
    ctap2 = SimpleNamespace(info=_make_fake_info())
    mgr = FidoManager(
        device_lister=lambda: iter([dev]),
        ctap2_factory=lambda _d: ctap2,
        client_pin_factory=lambda c: _FakeClientPin(c),
        credman_factory=_FakeCredMan,
    )
    app = create_app(manager=mgr, session_token=session_token, pin_ttl_seconds=60)
    return TestClient(app)


def test_csrf_and_origin_guards():
    client = _build_client("secret-token")

    # Root HTML injects session token and sends security headers
    html_resp = client.get("/")
    assert html_resp.status_code == 200
    assert "secret-token" in html_resp.text
    assert html_resp.headers["x-frame-options"] == "DENY"

    # Missing CSRF token is rejected
    assert client.get("/api/devices").status_code == 403

    # Foreign Origin header is rejected even with CSRF token
    resp_foreign = client.get(
        "/api/devices",
        headers={"X-CSRF-Token": "secret-token", "Origin": "https://evil.example"},
    )
    assert resp_foreign.status_code == 403

    # Disallowed Host header is rejected
    resp_bad_host = client.get(
        "/api/devices",
        headers={"X-CSRF-Token": "secret-token", "Host": "evil.example:8765"},
    )
    assert resp_bad_host.status_code == 403


def test_session_unlock_list_delete_and_lock():
    client = _build_client("secret-token")
    headers = {"X-CSRF-Token": "secret-token"}

    # Devices endpoint works without PIN
    devs = client.get("/api/devices", headers=headers)
    assert devs.status_code == 200
    assert devs.json()[0]["firmware_version"] == "5.7.4"

    # Listing without PIN while locked returns 401
    assert (
        client.post("/api/credentials/list", headers=headers, json={}).status_code == 401
    )

    # Unlock + list credentials
    resp = client.post(
        "/api/credentials/list",
        headers=headers,
        json={"pin": "123456", "remember_for_session": True},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["credentials"]) == 2

    # Session is now unlocked
    sess = client.get("/api/session", headers=headers).json()
    assert sess["unlocked"] is True

    # Delete requires matching RP confirmation when expected_rp_id is set
    cred_id = b64url_encode(b"cred-github-1")
    bad_del = client.post(
        "/api/credentials/delete",
        headers=headers,
        json={
            "credential_id_b64url": cred_id,
            "expected_rp_id": "github.com",
            "confirm_rp_id": "wrong.com",
        },
    )
    assert bad_del.status_code == 400

    good_del = client.post(
        "/api/credentials/delete",
        headers=headers,
        json={
            "credential_id_b64url": cred_id,
            "expected_rp_id": "github.com",
            "confirm_rp_id": "github.com",
        },
    )
    assert good_del.status_code == 200

    # Lock clears volatile PIN
    client.post("/api/session/lock", headers=headers)
    assert client.post("/api/credentials/list", headers=headers, json={}).status_code == 401


def test_api_surfaces_non_ctap2_device_and_returns_501_on_list():
    u2f_dev = _FakeDevice(
        path="u2f-1",
        product_name="Yubikey 4 OTP+U2F+CCID",
        capabilities=CAPABILITY.WINK,
    )

    def raise_no_ctap2(_dev):
        raise ValueError("Device does not support CTAP2.")

    mgr = FidoManager(
        device_lister=lambda: iter([u2f_dev]),
        ctap2_factory=raise_no_ctap2,
    )
    client = TestClient(create_app(manager=mgr, session_token="secret-token"))
    headers = {"X-CSRF-Token": "secret-token"}

    devs = client.get("/api/devices", headers=headers)
    assert devs.status_code == 200
    body = devs.json()
    assert len(body) == 1
    assert body[0]["supports_ctap2"] is False
    assert body[0]["versions"] == ["U2F_V2"]
    assert "CTAP2 / FIDO2 not supported" in body[0]["status_note"]

    resp = client.post("/api/credentials/list", headers=headers, json={"pin": "123456"})
    assert resp.status_code == 501
    assert "CTAP2 / FIDO2 not supported" in resp.json()["detail"]
