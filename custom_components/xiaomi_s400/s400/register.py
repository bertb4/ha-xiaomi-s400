"""Experimental, owner-initiated Mi Home v2 BLE registration.

Based on the documented protocol at https://github.com/dnandha/miauth/tree/main/doc.
Registration establishes NEW credentials; it must never be attempted automatically.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .auth import AuthError, NotifyHub, _recv_multiframe, _wait, _write, _write_parcel
from .protocol import (
    AVDTP, UPNP, CMD_GET_INFO, CMD_SET_KEY, CMD_SEND_DATA, CMD_SEND_DID,
    CMD_AUTH, CFM_REGISTER_OK, RCV_RDY, RCV_OK,
)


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


def derive_registration_keys(
    private_key: ec.EllipticCurvePrivateKey, peer_key: bytes, device_id: bytes
) -> tuple[RegistrationKeys, bytes]:
    """Derive fresh credentials and the encrypted device-ID confirmation."""
    if len(peer_key) != 64 or len(device_id) != 20:
        raise AuthError("Unexpected registration key or device ID length")
    try:
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + peer_key)
    except ValueError as err:
        raise AuthError("Invalid registration public key") from err
    shared = private_key.exchange(ec.ECDH(), peer)
    material = HKDF(
        algorithm=hashes.SHA256(), length=64, salt=None, info=b"mible-setup-info"
    ).derive(shared)
    keys = RegistrationKeys(material[:12], material[12:28])
    ciphertext = AESCCM(material[28:44], tag_length=4).encrypt(
        bytes(range(16, 28)), device_id, b"devID"
    )
    return keys, ciphertext


async def register(client: Any, timeout: float = 8.0) -> RegistrationKeys:
    """Register a scale in its owner-authorized pairing mode.

    Never manufacture a missing device ID or try to bypass a rejection.
    The caller owns the connection and must verify login on a fresh connection.
    """
    hub = NotifyHub()
    with _registration_stage("subscribe_notifications"):
        for uuid in (UPNP, AVDTP):
            await client.start_notify(uuid, hub.make_callback(uuid))
        upnp = hub.queue(UPNP)
        avdtp = hub.queue(AVDTP)
        await asyncio.sleep(0.3)

    with _registration_stage("get_device_info"):
        await _write(client, UPNP, CMD_GET_INFO)
        info = await _recv_multiframe(client, avdtp, timeout)
        device_id = info[4:]
        if len(device_id) != 20 or not any(device_id):
            raise RegistrationError(
                "get_device_info", f"missing or invalid device ID (length={len(device_id)}, expected=20)"
            )

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )[1:]

    async def send_parcel(header: bytes, payload: bytes) -> None:
        await _write(client, AVDTP, header)
        if await _wait(avdtp, timeout) != RCV_RDY:
            raise AuthError("Scale not ready for registration parcel")
        await _write_parcel(client, AVDTP, payload)
        if await _wait(avdtp, timeout) != RCV_OK:
            raise AuthError("Scale rejected registration parcel")

    with _registration_stage("exchange_public_keys"):
        await _write(client, UPNP, CMD_SET_KEY)
        await send_parcel(CMD_SEND_DATA, public_key)
        peer_key = await _recv_multiframe(client, avdtp, timeout)
        keys, encrypted_id = derive_registration_keys(private_key, peer_key, device_id)
    with _registration_stage("send_encrypted_device_id"):
        await send_parcel(CMD_SEND_DID, encrypted_id)
    with _registration_stage("registration_confirmation"):
        await _write(client, UPNP, CMD_AUTH)
        if await _wait(upnp, timeout) != CFM_REGISTER_OK:
            raise RegistrationError("registration_confirmation", "scale did not authorize registration")
    return keys
