"""Simulated registration exchange and rejection (not hardware validation)."""
from __future__ import annotations

import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from custom_components.xiaomi_s400.s400.protocol import (
    AVDTP, UPNP, CMD_GET_INFO, CMD_SET_KEY, CMD_SEND_DATA, CMD_SEND_DID,
    CMD_AUTH, CFM_REGISTER_OK, CFM_REGISTER_ERR, RCV_RDY, RCV_OK,
)
from custom_components.xiaomi_s400.s400.register import RegistrationError, new_local_device_id, register


class FakeRegistration:
    """Independent scale-side implementation of the documented handshake."""

    def __init__(self, *, reject=False, missing_id=False):
        self.reject = reject
        self.device_id = b"" if missing_id else b"1234567890123456789\0"
        self.assigned_id = None
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.callbacks = {}
        self.outgoing = b""
        self.receiving = None
        self.chunks = []
        self.material = None
        self.confirmed = False

    async def start_notify(self, uuid, callback):
        self.callbacks[uuid] = callback

    def notify(self, uuid, data):
        self.callbacks[uuid](None, bytearray(data))

    def parcel(self, data):
        self.outgoing = data
        count = (len(data) + 17) // 18
        self.notify(AVDTP, b"\0\0\0\0" + count.to_bytes(2, "little"))

    async def write_gatt_char(self, uuid, data, response=False):
        if uuid == UPNP:
            if data == CMD_GET_INFO:
                self.parcel(b"\0" * 4 + self.device_id)
            elif data == CMD_SET_KEY:
                pass
            elif data == CMD_AUTH:
                self.notify(UPNP, CFM_REGISTER_OK if self.confirmed and not self.reject else CFM_REGISTER_ERR)
            else:
                raise AssertionError("Unexpected command")
        elif data == RCV_RDY:
            for i in range(0, len(self.outgoing), 18):
                self.notify(AVDTP, (i // 18 + 1).to_bytes(2, "little") + self.outgoing[i:i+18])
        elif data == RCV_OK:
            pass
        elif data in (CMD_SEND_DATA, CMD_SEND_DID):
            self.receiving = data
            self.chunks = []
            self.notify(AVDTP, RCV_RDY)
        else:
            assert self.receiving is not None
            self.chunks.append(data[2:])
            count = int.from_bytes(self.receiving[-2:], "little")
            if len(self.chunks) != count:
                return
            payload = b"".join(self.chunks)
            self.notify(AVDTP, RCV_OK)
            if self.receiving == CMD_SEND_DATA:
                client_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + payload)
                secret = self.key.exchange(ec.ECDH(), client_key)
                self.material = HKDF(algorithm=hashes.SHA256(), length=64, salt=None,
                                     info=b"mible-setup-info").derive(secret)
                self.parcel(self.key.public_key().public_bytes(
                    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
                )[1:])
            else:
                decrypted = AESCCM(self.material[28:44], tag_length=4).decrypt(
                    bytes(range(16, 28)), payload, b"devID")
                self.assigned_id = decrypted
                # Simulate a device accepting a fresh local ID only when unbound.
                self.confirmed = (decrypted == self.device_id if self.device_id else
                                  len(decrypted) == 20 and decrypted.startswith(b"\0blt.3."))
            self.receiving = None


class RegistrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_s400_v2_stops_before_key_exchange(self):
        class VersionTwoScale(FakeRegistration):
            async def write_gatt_char(self, uuid, data, response=False):
                writes.append(data)
                if uuid == UPNP and data == CMD_GET_INFO:
                    self.parcel(bytes.fromhex("02000000") + self.device_id)
                    return
                await super().write_gatt_char(uuid, data, response)

        for missing in (True, False):
            writes = []
            with self.assertRaises(RegistrationError) as caught:
                await register(VersionTwoScale(missing_id=missing), timeout=1)
            self.assertEqual(caught.exception.stage, "server_binding" if missing else "get_device_info")
            self.assertEqual(writes, [CMD_GET_INFO, RCV_RDY, RCV_OK])

    async def test_id_readiness_timeout(self):
        class SilentScale(FakeRegistration):
            async def write_gatt_char(self, uuid, data, response=False):
                if data != CMD_SEND_DID:
                    await super().write_gatt_char(uuid, data, response)

        with self.assertRaises(RegistrationError) as caught:
            await register(SilentScale(missing_id=True), timeout=0.1)
        self.assertEqual(caught.exception.stage, "send_encrypted_device_id")
        self.assertIn("readiness", caught.exception.reason)

    async def test_register(self):
        scale = FakeRegistration()
        keys = await register(scale, timeout=1)
        self.assertTrue(scale.confirmed)
        self.assertEqual(keys.token, scale.material[:12])
        self.assertEqual(keys.bindkey, scale.material[12:28])
        self.assertNotIn(keys.token.hex(), repr(keys))

    async def test_rejection(self):
        with self.assertRaises(RegistrationError) as caught:
            await register(FakeRegistration(reject=True), timeout=1)
        self.assertEqual(caught.exception.stage, "registration_confirmation")
        self.assertIn("did not authorize", caught.exception.reason)

    async def test_missing_device_id(self):
        scale = FakeRegistration(missing_id=True)
        keys = await register(scale, timeout=1)
        self.assertTrue(scale.confirmed)
        self.assertEqual(len(scale.assigned_id), 20)
        self.assertTrue(scale.assigned_id.startswith(b"\0blt.3."))
        self.assertEqual(keys.token, scale.material[:12])
        self.assertEqual(keys.bindkey, scale.material[12:28])

    def test_local_identifier_format(self):
        first = new_local_device_id()
        second = new_local_device_id()
        self.assertEqual(len(first), 20)
        self.assertNotEqual(first, second)
        self.assertTrue(first[1:].decode("ascii").startswith("blt.3."))

    async def test_malformed_device_info(self):
        class TruncatedScale(FakeRegistration):
            async def write_gatt_char(self, uuid, data, response=False):
                if uuid == UPNP and data == CMD_GET_INFO:
                    self.parcel(b"\0" * 3)
                    return
                await super().write_gatt_char(uuid, data, response)

        scale = TruncatedScale()
        with self.assertRaises(RegistrationError) as caught:
            await register(scale, timeout=1)
        self.assertEqual(caught.exception.stage, "get_device_info")
        self.assertIn("total length=3", caught.exception.reason)
        self.assertIsNone(scale.assigned_id)

    async def test_empty_transfer_is_not_unbound_response(self):
        class EmptyScale(FakeRegistration):
            async def write_gatt_char(self, uuid, data, response=False):
                if uuid == UPNP and data == CMD_GET_INFO:
                    self.parcel(b"")
                    return
                await super().write_gatt_char(uuid, data, response)

        scale = EmptyScale()
        with self.assertRaises(RegistrationError) as caught:
            await register(scale, timeout=1)
        self.assertEqual(caught.exception.stage, "get_device_info")
        self.assertIn("frame count (0)", caught.exception.reason)
        self.assertIsNone(scale.assigned_id)

    async def test_out_of_order_info_fragment(self):
        class OutOfOrderScale(FakeRegistration):
            async def write_gatt_char(self, uuid, data, response=False):
                if data == RCV_RDY:
                    self.notify(AVDTP, b"\x02\0" + b"\0" * 4)
                    return
                await super().write_gatt_char(uuid, data, response)

        scale = OutOfOrderScale(missing_id=True)
        with self.assertRaises(RegistrationError) as caught:
            await register(scale, timeout=1)
        self.assertEqual(caught.exception.stage, "get_device_info")
        self.assertIn("out-of-order", caught.exception.reason)
        self.assertIsNone(scale.assigned_id)

    async def test_device_info_timeout(self):
        class SilentScale(FakeRegistration):
            async def write_gatt_char(self, uuid, data, response=False):
                if uuid == UPNP and data == CMD_GET_INFO:
                    return
                await super().write_gatt_char(uuid, data, response)

        with self.assertRaises(RegistrationError) as caught:
            await register(SilentScale(), timeout=0.01)
        self.assertEqual(caught.exception.stage, "get_device_info")
        self.assertEqual(caught.exception.reason, "timeout waiting for scale")

    async def test_backend_error_redacted(self):
        class FailedScale(FakeRegistration):
            async def start_notify(self, uuid, callback):
                raise RuntimeError("sensitive raw data")

        with self.assertRaises(RegistrationError) as caught:
            await register(FailedScale(), timeout=1)
        self.assertEqual(caught.exception.stage, "subscribe_notifications")
        self.assertEqual(caught.exception.reason, "RuntimeError")
        self.assertNotIn("sensitive raw data", str(caught.exception))


class FirmwareTests(unittest.IsolatedAsyncioTestCase):
    async def test_firmware_read(self):
        from custom_components.xiaomi_s400.s400.firmware import read_firmware_version

        class Client:
            async def read_gatt_char(self, uuid):
                if uuid.startswith("00000004"):
                    return b"2.1.1_0006\0"
                raise RuntimeError()

        self.assertEqual(await read_firmware_version(Client()), "2.1.1_0006")
        self.assertIsNone(await read_firmware_version(object()))

    def test_compare_versions(self):
        from custom_components.xiaomi_s400.s400.firmware import update_status

        self.assertEqual(update_status("2.1.1_0006", "2.1.1_0010"), "newer_version")
        self.assertEqual(update_status("2.1.1_0010", "2.1.1_0010"), "no_newer_version")
        self.assertIsNone(update_status("2.1.1_0006", "0007"))
        self.assertIsNone(update_status(None, "2.1.1_0010"))
