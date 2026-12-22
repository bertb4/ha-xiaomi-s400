# S400 registration protocol version 2

## Physical scale

The S400 tested over Bleak advertised MiBeacon product ID `0x3BD5`, firmware
`2.1.1_0006` and an unregistered state. The complete GET_INFO payload was
`02 00 00 00` (registration protocol 2 with zero input/output authentication
capabilities and no existing DID). The scale exchanged ECDH public keys but
did not acknowledge the legacy encrypted-DID transfer header. It continued to
advertise as unregistered after disconnection.

## Android app analysis

Source for this analysis: Xiaomi Home for Android, package
`com.xiaomi.smarthome`, version 11.10.703 (111017031), obtained from Xiaomi's
app store. APK SHA-256:
`682541eb1ac2addb477899bdd210021c2809af5bfeabe683f4c83899540becdd`.

The standard registration connector in `classes10.dex` parses the first two
GET_INFO bytes as the protocol version and the two nibbles of the third byte
as the authentication capabilities. It explicitly selects the version-2
server-binding branch after key agreement and DID allocation.

| Phase | Observed app behavior |
|---|---|
| Device info and key exchange | GET_INFO followed by registration start and ECDH public-key exchange. |
| Key derivation | HKDF using HMAC-SHA256. The derived 64 bytes include the 12-byte login token, 16-byte advertisement bindkey and 16-byte DID encryption key, in that order. |
| Allocate DID | Account-authenticated POST to `/device/bltapplydid`, supplying MAC, model, newly derived token, optional existing DID and home context. |
| Bind DID | Account-authenticated POST to `/v2/device/ble_standard_bind` with the allocated DID, token, bindkey, MAC and home context. |
| Authorization | The response includes `success`, `cloud_cert`, `cloud_sign` and `utc`. The app uses the server signature to construct the encrypted BLE transfer described below. |
| Completion | The app sends the encrypted parcel with transfer type 0 and handles the registration result. A fresh authenticated login is required before accepting the keys in Home Assistant. |

The version-2 authorization plaintext has 88 bytes:

| Offset | Length | Field |
|---|---:|---|
| 0 | 20 | Allocated DID, formatted to a fixed-width field |
| 20 | 64 | Decoded cloud signature |
| 84 | 4 | UTC timestamp, little-endian |

The app encrypts this payload with the derived DID encryption key, a 12-byte
all-zero nonce and AAD `devID`. Its encryption helper appends a four-byte
authentication tag. The legacy protocol sends an encrypted 20-byte DID using
a different nonce. At the integration's 18-byte fragmentation size, the
92-byte v2 authorization ciphertext would require six fragments.

Relevant obfuscated classes in this APK include the standard-auth connector
(`OooOO0`), its callback `j91` in `classes10.dex`, the networking methods
in `nza` in `classes2.dex`, and the AES helper `a1i` in `classes7.dex`.
These names may change across builds.

## Home Assistant implementation options

The existing Xiaomi Cloud QR login and signed request implementation in
`cloud.py` provides a possible foundation for reproducing the app's two
binding requests inside Home Assistant. The integration would need to:

1. Establish an authenticated cloud session with the user's explicit consent
   to register the scale.
2. Derive fresh credentials over BLE and allocate a DID with Xiaomi Cloud.
3. Request and validate the version-2 authorization payload.
4. Encrypt and transfer it, check the device's result, and verify login on
   a new BLE connection before saving credentials.

This would remove the Android app requirement while retaining Xiaomi as the
provisioning authority. Measurements could continue locally afterward. The
exact server parameters, BLE completion sequence and account behavior still
need validation against a real registration.

Fully offline registration would require a supported offline provisioning
path or a firmware implementation that does not require the cloud signature.
The app contains a client that consumes the server-produced signature; this
analysis has found no local signing path. The app code alone cannot establish
which firmware checks are enforced. The physical S400's signature verification
has not been tested. Xiaomi's published standard-auth SDK documentation
describes the device authentication library as closed source, so firmware
analysis or an authorized controlled device test would be needed to resolve
that question.

References:

- [Xiaomi app store](https://app.mi.com/details?id=com.xiaomi.smarthome)
- [Xiaomi BLE standard-auth SDK](https://github.com/MiEcosystem/mijia_ble)
- [Xiaomi standard BLE integration documentation](https://github.com/MiEcosystem/miio_open/blob/master/ble/02-%E6%A0%87%E5%87%86BLE%E6%8E%A5%E5%85%A5%E5%BC%80%E5%8F%91.md)
