"""Experimental, owner-initiated Mi Home v2 BLE registration.

Based on the documented protocol at https://github.com/dnandha/miauth/tree/main/doc.
Registration establishes NEW credentials; it must never be attempted automatically.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import string
from collections.abc import Awaitable, Callable
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .auth import AuthError, NotifyHub, _wait, _write, _write_parcel
from .protocol import (
    AVDTP, UPNP, CMD_GET_INFO, CMD_SET_KEY, CMD_SEND_DATA, CMD_SEND_DID,
    CMD_AUTH, CFM_REGISTER_OK, RCV_RDY, RCV_OK,
)


_LOGGER = logging.getLogger(__name__)


def new_local_device_id() -> bytes:
    """Assign a new application-side ID, not an existing Xiaomi account/device ID.

    The 20-byte wire shape is documented by the independent local provisioning
    implementation at github.com/kbpk/xiaomi-lywsd02mmc-homeassistant (docs/protocol.md).
    Use fresh randomness and our own suffix. S400 compatibility is experimental.
    """
    alphabet = string.ascii_letters + string.digits
    unique = "".join(secrets.choice(alphabet) for _ in range(6))
    return b"\0blt.3.129v" + unique.encode("ascii") + b"HAA"


async def _recv_registration_parcel(
    client: Any, queue: asyncio.Queue[bytes], timeout: float, *, stage: str, max_frames: int
) -> bytes:
    """Require a complete ordered transfer before trusting an absent device ID."""
    header = await _wait(queue, timeout)
    if len(header) != 6 or header[:3] != b"\0\0\0" or (stage == "get_device_info" and header[3] != 0):
        raise RegistrationError(stage, "invalid transfer header")
    count = int.from_bytes(header[4:6], "little")
    if not 1 <= count <= max_frames:
        raise RegistrationError(stage, f"invalid transfer frame count ({count})")
    await _write(client, AVDTP, RCV_RDY)
    result = bytearray()
    for expected in range(1, count + 1):
        frame = await _wait(queue, timeout)
        if not 3 <= len(frame) <= 20 or int.from_bytes(frame[:2], "little") != expected:
            raise RegistrationError(stage, f"invalid or out-of-order transfer fragment ({expected}/{count})")
        result.extend(frame[2:])
    await _write(client, AVDTP, RCV_OK)
    _LOGGER.info("Local registration %s: received %s bytes in %s fragments", stage, len(result), count)
    return bytes(result)


class RegistrationError(AuthError):
    """Report a safe registration phase and reason without raw packets or keys."""

    def __init__(self, stage: str, reason: str) -> None:
        self.stage = stage
        self.reason = reason
        super().__init__(f"{stage}: {reason}")


@contextmanager
def _registration_stage(stage: str):
    """Translate transport and protocol failures into safe diagnostic categories."""
    try:
        yield
    except RegistrationError:
        raise
    except TimeoutError:
        raise RegistrationError(stage, "timeout waiting for scale") from None
    except AuthError:
        raise RegistrationError(stage, "unexpected protocol response") from None
    except Exception as err:  # noqa: BLE001 - raw backend errors may include payloads
        raise RegistrationError(stage, type(err).__name__) from None


@dataclass(frozen=True, repr=False)
class RegistrationKeys:
    """Secrets to persist only after registration and a fresh login succeed."""

    token: bytes
    bindkey: bytes


def _derive_material(
    private_key: ec.EllipticCurvePrivateKey, peer_key: bytes
) -> tuple[RegistrationKeys, bytes]:
    """Derive credentials and the setup encryption key."""
    if len(peer_key) != 64:
        raise AuthError("Unexpected registration key length")
    try:
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + peer_key)
    except ValueError as err:
        raise AuthError("Invalid registration public key") from err
    shared = private_key.exchange(ec.ECDH(), peer)
    material = HKDF(
        algorithm=hashes.SHA256(), length=64, salt=None, info=b"mible-setup-info"
    ).derive(shared)
    keys = RegistrationKeys(material[:12], material[12:28])
    return keys, material[28:44]


Authorize = Callable[[RegistrationKeys], Awaitable[tuple[bytes, bytes]]]


async def register(client: Any, timeout: float = 8.0, *, authorize: Authorize | None = None) -> RegistrationKeys:
    """Register once. The caller must verify login on a fresh connection."""
    hub = NotifyHub()
    with _registration_stage("subscribe_notifications"):
        for uuid in (UPNP, AVDTP):
            await client.start_notify(uuid, hub.make_callback(uuid))
        upnp = hub.queue(UPNP)
        avdtp = hub.queue(AVDTP)
        await asyncio.sleep(0.3)

    with _registration_stage("get_device_info"):
        await _write(client, UPNP, CMD_GET_INFO)
        info = await _recv_registration_parcel(
            client, avdtp, timeout, stage="get_device_info", max_frames=2
        )
        if len(info) not in (4, 24):
            raise RegistrationError("get_device_info", f"malformed device info (total length={len(info)})")
        version = int.from_bytes(info[:2], "little")
        if version > 2 or info[2]:
            raise RegistrationError("get_device_info", "unsupported version or pairing capabilities")
        if version == 2 and info != bytes.fromhex("02000000"):
            raise RegistrationError("get_device_info", "expected an unbound version 2 scale")
        if version == 2 and authorize is None:
            raise RegistrationError("server_binding", "version 2 uses Xiaomi Home server binding")
        if authorize is not None and version != 2:
            raise RegistrationError("get_device_info", "expected an unbound version 2 scale")
        if len(info) == 24 and not any(info[4:]):
            raise RegistrationError("get_device_info", "empty device identifier")

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )[1:]

    async def send_parcel(stage: str, header: bytes, payload: bytes) -> None:
        await _write(client, AVDTP, header)
        try:
            ready = await _wait(avdtp, timeout)
        except TimeoutError:
            raise RegistrationError(stage, "timeout waiting for transfer readiness") from None
        if ready != RCV_RDY:
            raise AuthError("Scale not ready for registration parcel")
        await _write_parcel(client, AVDTP, payload)
        try:
            ack = await _wait(avdtp, timeout)
        except TimeoutError:
            raise RegistrationError(stage, "timeout waiting for payload acknowledgment") from None
        if ack != RCV_OK:
            raise AuthError("Scale rejected registration parcel")

    with _registration_stage("exchange_public_keys"):
        await _write(client, UPNP, CMD_SET_KEY)
        await send_parcel("exchange_public_keys", CMD_SEND_DATA, public_key)
        peer_key = await _recv_registration_parcel(
            client, avdtp, timeout, stage="exchange_public_keys", max_frames=4
        )
        keys, setup_key = _derive_material(private_key, peer_key)
    if not upnp.empty():
        raise RegistrationError("exchange_public_keys", "unexpected early registration result")
    if authorize is not None:
        with _registration_stage("cloud_binding"):
            async with asyncio.timeout(25):
                plaintext, certificate = await authorize(keys)
            if len(plaintext) != 88 or not 1 <= len(certificate) <= 4096:
                raise RegistrationError("cloud_binding", "invalid authorization payload")
    else:
        plaintext = info[4:] or new_local_device_id()
    with _registration_stage("send_encrypted_device_id"):
        encrypted = AESCCM(setup_key, tag_length=4).encrypt(bytes(range(16, 28)), plaintext, b"devID")
        if authorize is None:
            await send_parcel("send_encrypted_device_id", CMD_SEND_DID, encrypted)
        else:
            if not upnp.empty():
                raise RegistrationError("cloud_binding", "unexpected registration result during cloud binding")
            # The v2 app signals server success before sending both parcels.
            await _write(client, UPNP, CMD_AUTH)
            await send_parcel("send_encrypted_device_id", bytes.fromhex("000000000600"), encrypted)
    if authorize is not None:
        with _registration_stage("send_certificate"):
            count = (len(certificate) + 17) // 18
            await send_parcel("send_certificate", bytes.fromhex("00000007") + count.to_bytes(2, "little"), certificate)
    with _registration_stage("registration_confirmation"):
        if authorize is None:
            await _write(client, UPNP, CMD_AUTH)
        if await _wait(upnp, 15 if authorize else timeout) != CFM_REGISTER_OK:
            raise RegistrationError("registration_confirmation", "scale did not authorize registration")
    return keys
