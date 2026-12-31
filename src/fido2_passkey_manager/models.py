"""Data models and CTAP2 decoding helpers for fido2-passkey-manager."""

from __future__ import annotations

import base64
from typing import Any

from fido2.cose import CoseKey
from pydantic import BaseModel, Field

CRED_PROTECT_LABELS: dict[int, str] = {
    1: "userVerificationOptional",
    2: "userVerificationOptionalWithCredentialIDList",
    3: "userVerificationRequired",
}

COSE_CURVE_LABELS: dict[int, str] = {
    1: "P-256",
    2: "P-384",
    3: "P-521",
    4: "X25519",
    5: "X448",
    6: "Ed25519",
    7: "Ed448",
    8: "secp256k1",
}


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded base64url ASCII."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Decode unpadded or padded base64url ASCII into bytes."""
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def format_aaguid(aaguid: bytes | None) -> str | None:
    """Format a 16-byte AAGUID as a canonical UUID string."""
    if not aaguid:
        return None
    h = aaguid.hex()
    if len(h) != 32:
        return h
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def format_firmware_version(fw: int | None) -> str | None:
    """Decode a CTAP2 uint firmware version (e.g., 0x050704 -> '5.7.4')."""
    if fw is None:
        return None
    major = (fw >> 16) & 0xFF
    minor = (fw >> 8) & 0xFF
    patch = fw & 0xFF
    return f"{major}.{minor}.{patch}"


def decode_cose_summary(public_key: dict[Any, Any] | None) -> dict[str, Any]:
    """Summarize a COSE public key dictionary into human-readable metadata."""
    if not public_key:
        return {"algorithm": None, "algorithm_id": None, "curve": None}
    alg_id = public_key.get(3)
    alg_name = CoseKey.for_alg(alg_id).__name__ if alg_id is not None else None
    if alg_name == "UnsupportedKey" and alg_id is not None:
        alg_name = f"alg({alg_id})"
    crv_id = public_key.get(-1)
    curve = COSE_CURVE_LABELS.get(crv_id) if isinstance(crv_id, int) else None
    return {
        "algorithm": alg_name,
        "algorithm_id": alg_id,
        "curve": curve,
    }


def decode_printable_utf8(raw: bytes | None) -> str | None:
    """Return UTF-8 text if all characters are printable, else None."""
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if text.isprintable() else None


class DeviceInfo(BaseModel):
    """Non-sensitive hardware and CTAP2 capability details for an authenticator."""

    path: str
    product_name: str | None = None
    vid: int | None = None
    pid: int | None = None
    vid_hex: str | None = None
    pid_hex: str | None = None
    versions: list[str] = Field(default_factory=list)
    extensions: list[str] = Field(default_factory=list)
    aaguid: str | None = None
    firmware_version: str | None = None
    firmware_raw: int | None = None
    options: dict[str, bool] = Field(default_factory=dict)
    pin_uv_protocols: list[int] = Field(default_factory=list)
    remaining_disc_creds: int | None = None
    max_creds_in_list: int | None = None
    min_pin_length: int | None = None
    pin_set: bool = False
    pin_retries: int | None = None
    power_cycle_required: bool | None = None
    supports_ctap2: bool = True
    supports_cred_mgmt: bool = False
    supports_cred_update: bool = False
    status_note: str | None = None


class CredentialMetadata(BaseModel):
    """Summary counters from CTAP2 CredentialManagement get_metadata."""

    existing_resident_cred_count: int
    max_remaining_resident_cred_count: int


class PasskeyCredential(BaseModel):
    """A discoverable (resident) FIDO2 credential stored on an authenticator."""

    rp_id: str
    rp_name: str | None = None
    rp_id_hash_hex: str
    credential_id_hex: str
    credential_id_b64url: str
    credential_type: str = "public-key"
    user_id_hex: str
    user_id_text: str | None = None
    user_name: str | None = None
    user_display_name: str | None = None
    algorithm: str | None = None
    algorithm_id: int | None = None
    curve: str | None = None
    cred_protect: int | None = None
    cred_protect_label: str | None = None
    has_large_blob_key: bool = False
    third_party_payment: bool | None = None
    is_ssh_resident: bool = False


class CredentialInventory(BaseModel):
    """Full discoverable credential listing for a single authenticator."""

    device: DeviceInfo
    metadata: CredentialMetadata
    relying_parties: list[dict[str, Any]] = Field(default_factory=list)
    credentials: list[PasskeyCredential] = Field(default_factory=list)
