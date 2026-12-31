"""CTAP2 hardware communication and Credential Management service."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Callable, Iterator

from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, Ctap2, CredentialManagement
from fido2.hid import CAPABILITY, CtapHidDevice
from fido2.webauthn import PublicKeyCredentialDescriptor, PublicKeyCredentialUserEntity

from .models import (
    CRED_PROTECT_LABELS,
    CredentialInventory,
    CredentialMetadata,
    DeviceInfo,
    PasskeyCredential,
    b64url_decode,
    b64url_encode,
    decode_cose_summary,
    decode_printable_utf8,
    format_aaguid,
    format_firmware_version,
)


class FidoServiceError(Exception):
    """Base error raised by FidoManager."""


class DeviceNotFoundError(FidoServiceError):
    """Raised when no matching FIDO2 HID device is connected."""


class PinRequiredError(FidoServiceError):
    """Raised when a FIDO2 PIN is required or not yet set on the key."""


class PinValidationError(FidoServiceError):
    """Raised when PIN verification fails or PIN is blocked."""

    def __init__(self, message: str, retries_remaining: int | None = None):
        super().__init__(message)
        self.retries_remaining = retries_remaining


class UnsupportedOperationError(FidoServiceError):
    """Raised when the authenticator does not support the requested CTAP2 operation."""


def _extract_attr_or_key(obj: Any, key: str, default: Any = None) -> Any:
    """Read either a mapping key or dataclass/object attribute uniformly."""
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


class FidoManager:
    """High-level wrapper over CTAP2 device discovery, PIN auth, and CredentialManagement."""

    def __init__(
        self,
        device_lister: Callable[[], Iterator[Any]] = CtapHidDevice.list_devices,
        ctap2_factory: Callable[[Any], Any] = Ctap2,
        client_pin_factory: Callable[[Any], Any] = ClientPin,
        credman_factory: Callable[[Any, Any, bytes], Any] = CredentialManagement,
    ) -> None:
        self._device_lister = device_lister
        self._ctap2_factory = ctap2_factory
        self._client_pin_factory = client_pin_factory
        self._credman_factory = credman_factory

    @contextmanager
    def _open_device(self, device_path: str | None = None) -> Iterator[tuple[Any, Any]]:
        """Locate, open, and reliably close the target FIDO2 HID device."""
        devices = list(self._device_lister())
        if not devices:
            raise DeviceNotFoundError("No FIDO2 USB HID authenticator detected.")

        selected = None
        if device_path:
            for dev in devices:
                if str(dev.descriptor.path) == str(device_path):
                    selected = dev
                    break
            if selected is None:
                for dev in devices:
                    self._safe_close(dev)
                raise DeviceNotFoundError(f"FIDO2 device not found at path: {device_path}")
        else:
            selected = devices[0]

        for dev in devices:
            if dev is not selected:
                self._safe_close(dev)

        try:
            ctap2 = self._ctap2_factory(selected)
            yield selected, ctap2
        except CtapError as exc:
            raise self._map_ctap_error(exc) from exc
        except ValueError as exc:
            raise UnsupportedOperationError(
                f"CTAP2 / FIDO2 not supported by this authenticator: {exc}"
            ) from exc
        finally:
            self._safe_close(selected)

    @staticmethod
    def _safe_close(dev: Any) -> None:
        close_fn = getattr(dev, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass

    @staticmethod
    def _map_ctap_error(exc: CtapError, retries: int | None = None) -> FidoServiceError:
        """Translate low-level CTAP2 status codes into domain exceptions."""
        err = CtapError.ERR
        code = exc.code
        if code == err.PIN_INVALID:
            suffix = f" ({retries} retries left)" if retries is not None else ""
            return PinValidationError(f"Incorrect FIDO2 PIN{suffix}.", retries_remaining=retries)
        if code == err.PIN_AUTH_BLOCKED:
            return PinValidationError(
                "PIN authentication is temporarily blocked. Unplug and reinsert your YubiKey.",
                retries_remaining=retries,
            )
        if code == err.PIN_BLOCKED:
            return PinValidationError(
                "FIDO2 PIN is blocked (0 retries remaining). A FIDO2 reset is required.",
                retries_remaining=0,
            )
        if code == err.PIN_NOT_SET:
            return PinRequiredError("No FIDO2 PIN is set on this authenticator.")
        if code == err.PIN_REQUIRED:
            return PinRequiredError("A FIDO2 PIN is required for this operation.")
        if code == err.PIN_POLICY_VIOLATION:
            return PinValidationError("New PIN violates authenticator PIN length/policy requirements.")
        return FidoServiceError(f"CTAP2 error ({code.name if hasattr(code, 'name') else code}): {exc}")

    def _build_device_info(self, dev: Any, ctap2: Any) -> DeviceInfo:
        info = ctap2.info
        desc = dev.descriptor
        options = dict(getattr(info, "options", {}) or {})
        pin_set = bool(options.get("clientPin"))
        pin_retries: int | None = None
        power_cycle: bool | None = None
        if pin_set and ClientPin.is_supported(info):
            try:
                cp = self._client_pin_factory(ctap2)
                pin_retries, power_cycle = cp.get_pin_retries()
            except Exception:
                pass

        fw_raw = getattr(info, "firmware_version", None)
        aaguid_raw = getattr(info, "aaguid", None)
        vid = getattr(desc, "vid", None)
        pid = getattr(desc, "pid", None)

        return DeviceInfo(
            path=str(desc.path),
            product_name=getattr(desc, "product_name", None),
            vid=vid,
            pid=pid,
            vid_hex=f"0x{vid:04x}" if isinstance(vid, int) else None,
            pid_hex=f"0x{pid:04x}" if isinstance(pid, int) else None,
            versions=list(getattr(info, "versions", []) or []),
            extensions=list(getattr(info, "extensions", []) or []),
            aaguid=format_aaguid(aaguid_raw),
            firmware_version=format_firmware_version(fw_raw),
            firmware_raw=fw_raw,
            options={k: bool(v) for k, v in options.items()},
            pin_uv_protocols=list(getattr(info, "pin_uv_protocols", []) or []),
            remaining_disc_creds=getattr(info, "remaining_disc_creds", None),
            max_creds_in_list=getattr(info, "max_creds_in_list", None),
            min_pin_length=getattr(info, "min_pin_length", None),
            pin_set=pin_set,
            pin_retries=pin_retries,
            power_cycle_required=power_cycle,
            supports_cred_mgmt=CredentialManagement.is_supported(info),
            supports_cred_update=CredentialManagement.is_update_supported(info),
        )

    def _get_credman(self, ctap2: Any, pin: str) -> Any:
        info = ctap2.info
        if not CredentialManagement.is_supported(info):
            raise UnsupportedOperationError(
                "This authenticator does not support CTAP2 Credential Management."
            )
        if not info.options.get("clientPin"):
            raise PinRequiredError(
                "No FIDO2 PIN is configured on this key; set a PIN before managing passkeys."
            )
        if not pin:
            raise PinRequiredError("A FIDO2 PIN is required.")

        client_pin = self._client_pin_factory(ctap2)
        try:
            token = client_pin.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        except CtapError as exc:
            retries: int | None = None
            try:
                retries, _ = client_pin.get_pin_retries()
            except Exception:
                pass
            raise self._map_ctap_error(exc, retries=retries) from exc
        return self._credman_factory(ctap2, client_pin.protocol, token)

    def _build_non_ctap2_device_info(
        self,
        dev: Any,
        reason: Exception | None = None,
    ) -> DeviceInfo:
        """Build basic metadata for a U2F-only / non-CTAP2 FIDO HID device."""
        desc = dev.descriptor
        vid = getattr(desc, "vid", None)
        pid = getattr(desc, "pid", None)
        caps = getattr(dev, "capabilities", None)
        supports_u2f = isinstance(caps, int) and not bool(caps & CAPABILITY.NMSG)

        if supports_u2f:
            versions = ["U2F_V2"]
            status_note = (
                "CTAP2 / FIDO2 not supported (U2F / CTAP1 only). "
                "Discoverable passkeys cannot be stored or enumerated on this key."
            )
        else:
            versions = []
            suffix = f" ({reason})" if reason else ""
            status_note = f"CTAP2 / FIDO2 not supported{suffix}."

        return DeviceInfo(
            path=str(desc.path),
            product_name=getattr(desc, "product_name", None),
            vid=vid,
            pid=pid,
            vid_hex=f"0x{vid:04x}" if isinstance(vid, int) else None,
            pid_hex=f"0x{pid:04x}" if isinstance(pid, int) else None,
            versions=versions,
            pin_set=False,
            supports_ctap2=False,
            supports_cred_mgmt=False,
            supports_cred_update=False,
            status_note=status_note,
        )

    def list_devices(self) -> list[DeviceInfo]:
        """Return hardware and CTAP2 details for all connected FIDO2/U2F USB HID keys."""
        raw_devices = list(self._device_lister())
        results: list[DeviceInfo] = []
        for dev in raw_devices:
            try:
                ctap2 = self._ctap2_factory(dev)
                results.append(self._build_device_info(dev, ctap2))
            except (ValueError, CtapError) as exc:
                results.append(self._build_non_ctap2_device_info(dev, reason=exc))
            except Exception:
                # Skip unexpected non-FIDO devices cleanly while closing handles.
                continue
            finally:
                self._safe_close(dev)
        return results

    def get_device_info(self, device_path: str | None = None) -> DeviceInfo:
        """Return hardware and CTAP2 details for a specific (or first) authenticator."""
        with self._open_device(device_path) as (dev, ctap2):
            return self._build_device_info(dev, ctap2)

    def list_credentials(self, pin: str, device_path: str | None = None) -> CredentialInventory:
        """Enumerate all Relying Parties and discoverable passkeys stored on the key."""
        with self._open_device(device_path) as (dev, ctap2):
            device_info = self._build_device_info(dev, ctap2)
            credman = self._get_credman(ctap2, pin)

            raw_meta = credman.get_metadata()
            existing_count = int(raw_meta.get(CredentialManagement.RESULT.EXISTING_CRED_COUNT, 0))
            max_remaining = int(raw_meta.get(CredentialManagement.RESULT.MAX_REMAINING_COUNT, 0))
            metadata = CredentialMetadata(
                existing_resident_cred_count=existing_count,
                max_remaining_resident_cred_count=max_remaining,
            )

            rps_out: list[dict[str, Any]] = []
            creds_out: list[PasskeyCredential] = []

            for rp_entry in credman.enumerate_rps():
                rp_dict = rp_entry.get(CredentialManagement.RESULT.RP, {}) or {}
                rp_id = str(rp_dict.get("id", ""))
                rp_name = rp_dict.get("name")
                rp_id_hash = bytes(rp_entry[CredentialManagement.RESULT.RP_ID_HASH])

                rp_creds = list(credman.enumerate_creds(rp_id_hash))
                rps_out.append(
                    {
                        "rp_id": rp_id,
                        "rp_name": rp_name,
                        "rp_id_hash_hex": rp_id_hash.hex(),
                        "credential_count": len(rp_creds),
                    }
                )

                for cred in rp_creds:
                    cred_desc = cred[CredentialManagement.RESULT.CREDENTIAL_ID]
                    cred_id_bytes = bytes(_extract_attr_or_key(cred_desc, "id", b""))
                    cred_type = str(_extract_attr_or_key(cred_desc, "type", "public-key"))

                    user_entity = cred.get(CredentialManagement.RESULT.USER, {}) or {}
                    user_id_bytes = bytes(_extract_attr_or_key(user_entity, "id", b""))
                    user_name = _extract_attr_or_key(user_entity, "name")
                    user_display = _extract_attr_or_key(
                        user_entity,
                        "displayName",
                        _extract_attr_or_key(user_entity, "display_name"),
                    )

                    pub_key = cred.get(CredentialManagement.RESULT.PUBLIC_KEY)
                    cose_summary = decode_cose_summary(pub_key)
                    cred_protect = cred.get(CredentialManagement.RESULT.CRED_PROTECT)
                    large_blob_key = cred.get(CredentialManagement.RESULT.LARGE_BLOB_KEY)
                    third_party_payment = cred.get(CredentialManagement.RESULT.THIRD_PARTY_PAYMENT)

                    creds_out.append(
                        PasskeyCredential(
                            rp_id=rp_id,
                            rp_name=rp_name,
                            rp_id_hash_hex=rp_id_hash.hex(),
                            credential_id_hex=cred_id_bytes.hex(),
                            credential_id_b64url=b64url_encode(cred_id_bytes),
                            credential_type=cred_type,
                            user_id_hex=user_id_bytes.hex(),
                            user_id_text=decode_printable_utf8(user_id_bytes),
                            user_name=user_name,
                            user_display_name=user_display,
                            algorithm=cose_summary["algorithm"],
                            algorithm_id=cose_summary["algorithm_id"],
                            curve=cose_summary["curve"],
                            cred_protect=cred_protect,
                            cred_protect_label=(
                                CRED_PROTECT_LABELS.get(cred_protect, f"unknown({cred_protect})")
                                if cred_protect is not None
                                else None
                            ),
                            has_large_blob_key=bool(large_blob_key),
                            third_party_payment=third_party_payment,
                            is_ssh_resident=rp_id.startswith("ssh:"),
                        )
                    )

            return CredentialInventory(
                device=device_info,
                metadata=metadata,
                relying_parties=rps_out,
                credentials=creds_out,
            )

    def delete_credential(
        self,
        pin: str,
        credential_id_b64url: str,
        device_path: str | None = None,
    ) -> None:
        """Permanently delete a discoverable credential from the authenticator."""
        cred_id_bytes = b64url_decode(credential_id_b64url)
        descriptor = PublicKeyCredentialDescriptor(type="public-key", id=cred_id_bytes)
        with self._open_device(device_path) as (_dev, ctap2):
            credman = self._get_credman(ctap2, pin)
            credman.delete_cred(descriptor)

    def update_user_info(
        self,
        pin: str,
        credential_id_b64url: str,
        user_id_hex: str,
        user_name: str | None = None,
        user_display_name: str | None = None,
        device_path: str | None = None,
    ) -> None:
        """Update user metadata on an existing discoverable credential (CTAP 2.1)."""
        cred_id_bytes = b64url_decode(credential_id_b64url)
        user_id_bytes = bytes.fromhex(user_id_hex)
        descriptor = PublicKeyCredentialDescriptor(type="public-key", id=cred_id_bytes)
        user_entity = PublicKeyCredentialUserEntity(
            id=user_id_bytes,
            name=user_name,
            display_name=user_display_name,
        )
        with self._open_device(device_path) as (_dev, ctap2):
            if not CredentialManagement.is_update_supported(ctap2.info):
                raise UnsupportedOperationError(
                    "Authenticator does not support CTAP 2.1 update_user_info."
                )
            credman = self._get_credman(ctap2, pin)
            credman.update_user_info(descriptor, user_entity)

    def change_pin(
        self,
        old_pin: str,
        new_pin: str,
        device_path: str | None = None,
    ) -> None:
        """Change the authenticator's FIDO2 PIN."""
        if not old_pin or not new_pin:
            raise PinValidationError("Both current and new PINs are required.")
        with self._open_device(device_path) as (_dev, ctap2):
            if not ctap2.info.options.get("clientPin"):
                raise PinRequiredError("No PIN is currently set; use set_pin instead.")
            client_pin = self._client_pin_factory(ctap2)
            try:
                client_pin.change_pin(old_pin, new_pin)
            except CtapError as exc:
                retries: int | None = None
                try:
                    retries, _ = client_pin.get_pin_retries()
                except Exception:
                    pass
                raise self._map_ctap_error(exc, retries=retries) from exc
