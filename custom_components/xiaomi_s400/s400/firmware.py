"""Read-only firmware discovery and conservative version comparisons."""
from __future__ import annotations

import asyncio
import re
from typing import Any

FIRMWARE_UUIDS = (
    "00000004-0000-1000-8000-00805f9b34fb",  # Xiaomi version characteristic
    "00002a26-0000-1000-8000-00805f9b34fb",  # Standard GATT firmware revision
)
VERSION = re.compile(r"[0-9]+(?:[._][0-9]+){0,4}")


def parse_version(value: bytes | str) -> str | None:
    try:
        version = value.decode("ascii").strip("\0 ") if isinstance(value, bytes) else value.strip()
    except UnicodeError:
        return None
    return version if VERSION.fullmatch(version) and len(version) <= 32 else None


def update_status(installed: str | None, latest: str | None) -> str | None:
    """Compare only the same component layout; never guess across variants."""
    if not installed or not latest or not parse_version(installed) or not parse_version(latest):
        return None
    if re.sub(r"[0-9]+", "N", installed) != re.sub(r"[0-9]+", "N", latest):
        return None
    old = tuple(map(int, re.findall(r"[0-9]+", installed)))
    new = tuple(map(int, re.findall(r"[0-9]+", latest)))
    return "newer_version" if new > old else "no_newer_version"


async def read_firmware_version(client: Any) -> str | None:
    """Best-effort local read; unsupported firmware must not break measurements."""
    for uuid in FIRMWARE_UUIDS:
        try:
            async with asyncio.timeout(3):
                raw = await client.read_gatt_char(uuid)
            if version := parse_version(bytes(raw)):
                return version
        except Exception:  # noqa: BLE001 - optional characteristics/proxy support
            continue
    return None
