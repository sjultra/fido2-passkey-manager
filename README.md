# FIDO2 Passkey Manager

A local-first **Web UI** and **CLI** for inspecting and managing **discoverable (resident) FIDO2 passkeys** stored on hardware security keys (such as YubiKeys) using CTAP2 Credential Management.

## Why a Local Backend?

Browsers deliberately block WebHID/WebUSB access to the FIDO usage page (`0xF1D0`), and WebAuthn restricts websites to credentials belonging to their own Relying Party ID. To list, inspect, update, or delete passkeys across all websites on a physical key, a local process must talk directly to the USB HID authenticator over CTAP2.

## Features

- **Device Diagnostics (no PIN required):** Firmware version, VID/PID, AAGUID, CTAP2 versions, extensions, PIN retry counter, and remaining resident credential slots.
- **Passkey Inventory (PIN-protected):** Lists Relying Parties (`rp.id`, `rp.name`), user metadata (`name`, `displayName`, `id`), credential IDs, COSE algorithm/curve (`ES256 / P-256`, `EdDSA / Ed25519`, etc.), `credProtect` level, and `ssh-keygen -O resident` keys.
- **Management Actions:** Update user metadata (`CTAP 2.1`), delete individual passkeys (with RP ID confirmation), change FIDO2 PIN, and export inventory JSON.
- **Local Security Controls:**
  - Binds strictly to loopback (`127.0.0.1` / `localhost`).
  - Validates `Host` and `Origin` headers and enforces a per-process `X-CSRF-Token`.
  - Never writes your FIDO2 PIN to disk; optional volatile in-memory unlock expires automatically and can be locked immediately.
  - Renders credential metadata safely via DOM `textContent` (no `innerHTML`).

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Launch the Local Web UI

```bash
fido2-passkey-manager serve
```

Then open `http://127.0.0.1:8765` (opened automatically unless `--no-browser` is passed).

### CLI Usage

```bash
# Inspect connected FIDO2 authenticators (no PIN required)
fido2-passkey-manager info

# List discoverable passkeys (prompts securely for PIN)
fido2-passkey-manager list

# Export inventory to a local JSON file
fido2-passkey-manager list --out my-passkeys.json

# Delete a specific credential
fido2-passkey-manager delete <credential_id_b64url>
```

## Running Tests

Tests use mocked CTAP2 devices and never require a physical key or real credentials:

```bash
pytest
```

## License

[MIT](LICENSE)
