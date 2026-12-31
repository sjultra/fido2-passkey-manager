"""Unit tests for FidoManager using mocked CTAP2 devices."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fido2.ctap import CtapError
from fido2.ctap2 import CredentialManagement
from fido2.hid import CAPABILITY

from fido2_passkey_manager.fido_service import (
    DeviceNotFoundError,
    FidoManager,
    PinRequiredError,
    PinValidationError,
    UnsupportedOperationError,
)
from fido2_passkey_manager.models import b64url_encode


def _make_fake_info(*, cred_mgmt: bool = True, client_pin: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        versions=["U2F_V2", "FIDO_2_0", "FIDO_2_1"],
        extensions=["credProtect", "hmac-secret"],
        aaguid=bytes.fromhex("00112233445566778899aabbccddeeff"),
        options={
            "rk": True,
            "credMgmt": cred_mgmt,
            "clientPin": client_pin,
            "pinUvAuthToken": True,
        },
        pin_uv_protocols=[2, 1],
        remaining_disc_creds=23,
        max_creds_in_list=8,
        min_pin_length=4,
        firmware_version=(5 << 16) | (7 << 8) | 4,
    )


class _FakeDevice:
    def __init__(
        self,
        path: str = "dev-1",
        product_name: str = "Mock Security Key",
        capabilities: int = CAPABILITY.CBOR | CAPABILITY.WINK,
    ):
        self.descriptor = SimpleNamespace(
            path=path,
            product_name=product_name,
            vid=0x1050,
            pid=0x0407,
        )
        self.capabilities = capabilities
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _FakeClientPin:
    def __init__(self, ctap2, *, expected_pin: str = "123456", retries: int = 8):
        self.protocol = SimpleNamespace(VERSION=2)
        self.expected_pin = expected_pin
        self.retries = retries
        self.changed_to: str | None = None

    def get_pin_retries(self):
        return (self.retries, False)

    def get_pin_token(self, pin: str, permissions):
        if pin != self.expected_pin:
            self.retries -= 1
            raise CtapError(CtapError.ERR.PIN_INVALID)
        return b"token-bytes"

    def change_pin(self, old_pin: str, new_pin: str):
        if old_pin != self.expected_pin:
            self.retries -= 1
            raise CtapError(CtapError.ERR.PIN_INVALID)
        self.changed_to = new_pin


class _FakeCredMan:
    def __init__(self, ctap2, protocol, token):
        self.deleted = []
        self.updated = []

    def get_metadata(self):
        return {
            CredentialManagement.RESULT.EXISTING_CRED_COUNT: 2,
            CredentialManagement.RESULT.MAX_REMAINING_COUNT: 23,
        }

    def enumerate_rps(self):
        return [
            {
                CredentialManagement.RESULT.RP: {"id": "github.com", "name": "GitHub"},
                CredentialManagement.RESULT.RP_ID_HASH: b"\xaa" * 32,
            },
            {
                CredentialManagement.RESULT.RP: {"id": "ssh:work", "name": "ssh:work"},
                CredentialManagement.RESULT.RP_ID_HASH: b"\xbb" * 32,
            },
        ]

    def enumerate_creds(self, rp_id_hash: bytes):
        if rp_id_hash == b"\xaa" * 32:
            return [
                {
                    CredentialManagement.RESULT.CREDENTIAL_ID: {
                        "type": "public-key",
                        "id": b"cred-github-1",
                    },
                    CredentialManagement.RESULT.USER: {
                        "id": b"user-1",
                        "name": "octocat",
                        "displayName": "The Octocat",
                    },
                    CredentialManagement.RESULT.PUBLIC_KEY: {1: 2, 3: -7, -1: 1},
                    CredentialManagement.RESULT.CRED_PROTECT: 2,
                }
            ]
        return [
            {
                CredentialManagement.RESULT.CREDENTIAL_ID: {
                    "type": "public-key",
                    "id": b"cred-ssh-1",
                },
                CredentialManagement.RESULT.USER: {
                    "id": b"openssh",
                    "name": "openssh",
                },
                CredentialManagement.RESULT.PUBLIC_KEY: {1: 1, 3: -8, -1: 6},
                CredentialManagement.RESULT.CRED_PROTECT: 3,
            }
        ]

    def delete_cred(self, descriptor):
        self.deleted.append(descriptor)

    def update_user_info(self, descriptor, user_entity):
        self.updated.append((descriptor, user_entity))


def test_list_devices_and_decode_fields():
    dev = _FakeDevice()
    ctap2 = SimpleNamespace(info=_make_fake_info())
    mgr = FidoManager(
        device_lister=lambda: iter([dev]),
        ctap2_factory=lambda _d: ctap2,
        client_pin_factory=lambda c: _FakeClientPin(c),
    )

    devices = mgr.list_devices()
    assert len(devices) == 1
    assert devices[0].firmware_version == "5.7.4"
    assert devices[0].aaguid == "00112233-4455-6677-8899-aabbccddeeff"
    assert devices[0].pin_retries == 8
    assert devices[0].supports_cred_mgmt is True
    assert dev.closed is True


def test_list_credentials_decodes_web_and_ssh_keys():
    dev = _FakeDevice()
    ctap2 = SimpleNamespace(info=_make_fake_info())
    mgr = FidoManager(
        device_lister=lambda: iter([dev]),
        ctap2_factory=lambda _d: ctap2,
        client_pin_factory=lambda c: _FakeClientPin(c),
        credman_factory=_FakeCredMan,
    )

    inventory = mgr.list_credentials(pin="123456")
    assert inventory.metadata.existing_resident_cred_count == 2
    assert len(inventory.credentials) == 2

    gh_cred, ssh_cred = inventory.credentials
    assert gh_cred.rp_id == "github.com"
    assert gh_cred.algorithm == "ES256"
    assert gh_cred.curve == "P-256"
    assert gh_cred.user_name == "octocat"
    assert gh_cred.user_display_name == "The Octocat"
    assert gh_cred.is_ssh_resident is False

    assert ssh_cred.rp_id == "ssh:work"
    assert ssh_cred.algorithm == "EdDSA"
    assert ssh_cred.curve == "Ed25519"
    assert ssh_cred.is_ssh_resident is True


def test_invalid_pin_reports_retries():
    dev = _FakeDevice()
    ctap2 = SimpleNamespace(info=_make_fake_info())
    cp = _FakeClientPin(ctap2, retries=6)
    mgr = FidoManager(
        device_lister=lambda: iter([dev]),
        ctap2_factory=lambda _d: ctap2,
        client_pin_factory=lambda _c: cp,
        credman_factory=_FakeCredMan,
    )

    with pytest.raises(PinValidationError) as exc_info:
        mgr.list_credentials(pin="wrong")
    assert exc_info.value.retries_remaining == 5


def test_delete_and_update_credential():
    dev = _FakeDevice()
    ctap2 = SimpleNamespace(info=_make_fake_info())
    created_credman: list[_FakeCredMan] = []

    def credman_factory(c, p, t):
        inst = _FakeCredMan(c, p, t)
        created_credman.append(inst)
        return inst

    mgr = FidoManager(
        device_lister=lambda: iter([dev]),
        ctap2_factory=lambda _d: ctap2,
        client_pin_factory=lambda c: _FakeClientPin(c),
        credman_factory=credman_factory,
    )

    cred_b64 = b64url_encode(b"cred-github-1")
    mgr.delete_credential(pin="123456", credential_id_b64url=cred_b64)
    assert len(created_credman[-1].deleted) == 1
    assert created_credman[-1].deleted[0].id == b"cred-github-1"

    mgr.update_user_info(
        pin="123456",
        credential_id_b64url=cred_b64,
        user_id_hex=b"user-1".hex(),
        user_name="newname",
        user_display_name="New Name",
    )
    assert len(created_credman[-1].updated) == 1
    assert created_credman[-1].updated[0][1].name == "newname"


def test_missing_device_and_unsupported_credman():
    mgr_empty = FidoManager(device_lister=lambda: iter([]))
    with pytest.raises(DeviceNotFoundError):
        mgr_empty.get_device_info()

    dev = _FakeDevice()
    ctap2_no_cm = SimpleNamespace(info=_make_fake_info(cred_mgmt=False))
    mgr_no_cm = FidoManager(
        device_lister=lambda: iter([dev]),
        ctap2_factory=lambda _d: ctap2_no_cm,
        client_pin_factory=lambda c: _FakeClientPin(c),
    )
    with pytest.raises(UnsupportedOperationError):
        mgr_no_cm.list_credentials(pin="123456")

    ctap2_no_pin = SimpleNamespace(info=_make_fake_info(client_pin=False))
    mgr_no_pin = FidoManager(
        device_lister=lambda: iter([dev]),
        ctap2_factory=lambda _d: ctap2_no_pin,
        client_pin_factory=lambda c: _FakeClientPin(c),
    )
    with pytest.raises(PinRequiredError):
        mgr_no_pin.list_credentials(pin="123456")


def test_list_devices_surfaces_u2f_only_non_ctap2_device():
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

    devices = mgr.list_devices()
    assert len(devices) == 1
    assert devices[0].product_name == "Yubikey 4 OTP+U2F+CCID"
    assert devices[0].vid_hex == "0x1050"
    assert devices[0].pid_hex == "0x0407"
    assert devices[0].supports_ctap2 is False
    assert devices[0].supports_cred_mgmt is False
    assert devices[0].versions == ["U2F_V2"]
    assert "CTAP2 / FIDO2 not supported" in (devices[0].status_note or "")
    assert "U2F" in (devices[0].status_note or "")
    assert u2f_dev.closed is True

    with pytest.raises(UnsupportedOperationError, match="CTAP2 / FIDO2 not supported"):
        mgr.list_credentials(pin="123456")
