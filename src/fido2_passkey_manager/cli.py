"""Command-line interface and local server launcher for fido2-passkey-manager."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import threading
import webbrowser
from pathlib import Path
from typing import Sequence

import uvicorn

from .app import create_app
from .fido_service import FidoManager, FidoServiceError


def _prompt_pin(prompt: str = "Enter FIDO2 PIN: ") -> str:
    return getpass.getpass(prompt)


def _cmd_info(manager: FidoManager, args: argparse.Namespace) -> int:
    devices = manager.list_devices()
    if args.json:
        payload = [d.model_dump() for d in devices]
        text = json.dumps(payload, indent=2)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
            print(f"Wrote device info JSON to {args.out}")
        else:
            print(text)
        return 0

    if not devices:
        print("No FIDO2 or U2F USB HID devices detected.")
        return 1

    for idx, dev in enumerate(devices, start=1):
        print(f"[{idx}] {dev.product_name or 'FIDO Authenticator'} (path={dev.path})")
        print(f"    VID/PID:          {dev.vid_hex} / {dev.pid_hex}")
        if not dev.supports_ctap2:
            print(f"    Versions:         {', '.join(dev.versions) or '-'}")
            print("    CTAP2 Support:    False")
            print(f"    Status:           {dev.status_note or 'CTAP2 / FIDO2 not supported.'}")
            continue
        print(f"    Firmware:         {dev.firmware_version} (raw={dev.firmware_raw})")
        print(f"    AAGUID:           {dev.aaguid}")
        print(f"    Versions:         {', '.join(dev.versions)}")
        print(f"    Extensions:       {', '.join(dev.extensions)}")
        print(f"    PIN Set:          {dev.pin_set} (retries={dev.pin_retries}, minLen={dev.min_pin_length})")
        print(f"    CredMgmt Support: {dev.supports_cred_mgmt} (update={dev.supports_cred_update})")
        print(f"    Remaining Slots:  {dev.remaining_disc_creds}")
    return 0


def _cmd_list(manager: FidoManager, args: argparse.Namespace) -> int:
    pin = _prompt_pin()
    inventory = manager.list_credentials(pin=pin, device_path=args.device)
    if args.json or args.out:
        text = inventory.model_dump_json(indent=2)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
            print(
                f"Saved {len(inventory.credentials)} passkey(s) across "
                f"{len(inventory.relying_parties)} RP(s) to {args.out}"
            )
        else:
            print(text)
        return 0

    meta = inventory.metadata
    print(
        f"Device: {inventory.device.product_name} | "
        f"Stored: {meta.existing_resident_cred_count} | "
        f"Remaining capacity: {meta.max_remaining_resident_cred_count}"
    )
    if not inventory.credentials:
        print("No discoverable (resident) passkeys found on this key.")
        return 0

    for idx, cred in enumerate(inventory.credentials, start=1):
        tag = " [SSH]" if cred.is_ssh_resident else ""
        print(f"\n[{idx}] RP: {cred.rp_id}{tag} ({cred.rp_name or '-'})")
        print(f"    User:          {cred.user_name or '-'} / {cred.user_display_name or '-'}")
        print(f"    User ID (hex): {cred.user_id_hex}")
        print(f"    Cred ID (b64): {cred.credential_id_b64url}")
        print(f"    Algorithm:     {cred.algorithm or '-'} ({cred.curve or '-'})")
        print(f"    CredProtect:   {cred.cred_protect_label or '-'}")
    return 0


def _cmd_delete(manager: FidoManager, args: argparse.Namespace) -> int:
    if not args.yes:
        confirm = input(
            f"Type DELETE to permanently remove credential {args.credential_id}: "
        ).strip()
        if confirm != "DELETE":
            print("Aborted.")
            return 1
    pin = _prompt_pin()
    manager.delete_credential(
        pin=pin,
        credential_id_b64url=args.credential_id,
        device_path=args.device,
    )
    print(f"Deleted credential {args.credential_id}")
    return 0


def _cmd_serve(manager: FidoManager, args: argparse.Namespace) -> int:
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            "Error: Binding outside loopback is blocked for hardware key security.",
            file=sys.stderr,
        )
        return 2

    app = create_app(manager=manager, pin_ttl_seconds=args.pin_ttl)
    url = f"http://{args.host}:{args.port}"
    print(f"Starting FIDO2 Passkey Manager Web UI at {url}")
    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fido2-passkey-manager",
        description="Inspect and manage FIDO2 discoverable passkeys on hardware security keys.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="Show connected FIDO2 authenticators (no PIN required)")
    p_info.add_argument("--json", action="store_true", help="Output JSON")
    p_info.add_argument("--out", help="Write JSON output to a file")

    p_list = sub.add_parser("list", help="List discoverable passkeys (prompts for FIDO2 PIN)")
    p_list.add_argument("--device", help="Specific HID device path")
    p_list.add_argument("--json", action="store_true", help="Output JSON")
    p_list.add_argument("--out", help="Write JSON inventory to a file")

    p_del = sub.add_parser("delete", help="Delete a discoverable passkey by base64url credential ID")
    p_del.add_argument("credential_id", help="Base64url credential ID")
    p_del.add_argument("--device", help="Specific HID device path")
    p_del.add_argument("--yes", action="store_true", help="Skip interactive confirmation")

    p_serve = sub.add_parser("serve", help="Start the local Web UI on 127.0.0.1")
    p_serve.add_argument("--host", default="127.0.0.1", help="Loopback bind address (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765)")
    p_serve.add_argument("--pin-ttl", type=int, default=180, help="Volatile PIN cache TTL in seconds")
    p_serve.add_argument("--no-browser", action="store_true", help="Do not open a browser automatically")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    manager = FidoManager()
    try:
        if args.command == "info":
            return _cmd_info(manager, args)
        if args.command == "list":
            return _cmd_list(manager, args)
        if args.command == "delete":
            return _cmd_delete(manager, args)
        if args.command == "serve":
            return _cmd_serve(manager, args)
    except FidoServiceError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
