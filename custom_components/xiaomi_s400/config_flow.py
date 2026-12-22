"""Config flow for Xiaomi S400."""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Mapping
from datetime import date
from typing import Any

from aiohttp import ClientSession
import voluptuous as vol
from bleak_retry_connector import BleakClientWithServiceCache, establish_connection
from homeassistant.components import bluetooth
from homeassistant.components.bluetooth import (
    BluetoothServiceInfoBleak,
    async_discovered_service_info,
)
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    ConfigSubentryFlow,
    OptionsFlow,
    SubentryFlowResult,
)
from homeassistant.const import CONF_ADDRESS, CONF_NAME
from homeassistant.core import callback
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_create_clientsession

from .cloud import SERVERS, CloudDevice, XiaomiCloud

from .const import (
    CONF_BINDKEY,
    CONF_BIRTHDAY,
    CONF_HEIGHT,
    CONF_MODE,
    CONF_PERSON_ENTITY,
    CONF_PROFILE_ID,
    CONF_SEX,
    CONF_TOKEN,
    DOMAIN,
    MIBEACON_UUID,
    MODE_AFTER,
    MODE_LIVE,
    S400_PRODUCT_IDS,
    SUBENTRY_PERSON,
)

from .s400.auth import AuthError, BadTokenError
from .s400.register import RegistrationError, RegistrationKeys, register
from .s400.session import S400Session

_LOGGER = logging.getLogger(__name__)

MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")


def normalize_token(value: str) -> str:
    """Return token as 24 lowercase hex chars or raise ValueError."""
    token = re.sub(r"[^0-9a-fA-F]", "", value).lower()
    if len(token) != 24:
        raise ValueError
    return token


def normalize_bindkey(value: str | None) -> str | None:
    """Return bindkey as 32 lowercase hex chars, None when empty, or raise ValueError."""
    if not value or not value.strip():
        return None
    key = re.sub(r"[^0-9a-fA-F]", "", value).lower()
    if len(key) != 32:
        raise ValueError
    return key


def is_pairing(info: BluetoothServiceInfoBleak) -> bool:
    """An unbound v4/v5 MiBeacon can be offered for owner-confirmed pairing."""
    if not is_s400(info) or not info.connectable:
        return False
    data = info.service_data[MIBEACON_UUID]
    if len(data) < 5:
        return False
    flags = int.from_bytes(data[:2], "little")
    return flags >> 12 in (4, 5) and not flags & 0x0100


def _secret() -> selector.TextSelector:
    return selector.TextSelector(selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD))


def is_s400(info: BluetoothServiceInfoBleak) -> bool:
    """Check the MiBeacon product id in FE95 service data."""
    data = info.service_data.get(MIBEACON_UUID)
    if not data or len(data) < 4:
        return False
    return int.from_bytes(data[2:4], "little") in S400_PRODUCT_IDS


class S400ConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow."""

    VERSION = 1

    def __init__(self) -> None:
        self._discovered: dict[str, str] = {}
        self._address: str | None = None
        self._qr_session: ClientSession | None = None
        self._cloud: XiaomiCloud | None = None
        self._cloud_task: asyncio.Task | None = None
        self._cloud_error: str | None = None
        self._prefill: dict[str, Any] = {}
        self._local_task: asyncio.Task | None = None
        self._local_error: str | None = None
        self._binding_cloud: XiaomiCloud | None = None
        self._binding_region = ""
        self._binding_started = False
        self._local_stage = "discovery"
        self._local_name = "Xiaomi S400"
        self._fw_task: asyncio.Task | None = None
        self._fw_cloud: XiaomiCloud | None = None
        self._fw_model = ""
        self._fw_region = ""
        self._fw_error = False
        self._keys_step = "credentials"  # where the cloud login hands its keys over

    @classmethod
    @callback
    def async_get_supported_subentry_types(cls, config_entry: ConfigEntry) -> dict[str, type[ConfigSubentryFlow]]:
        return {SUBENTRY_PERSON: PersonSubentryFlow}

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return S400OptionsFlow()

    def _release_qr(self, session: ClientSession) -> None:
        if self._qr_session is session:
            self._qr_session = None
            session.cookie_jar.clear()
            session.detach()

    @callback
    def async_remove(self) -> None:
        """Release the session even when the progress task never started."""
        if self._qr_session is not None:
            self._release_qr(self._qr_session)
        super().async_remove()

    async def _start_qr(self) -> tuple[XiaomiCloud, ClientSession]:
        session = async_create_clientsession(self.hass, auto_cleanup=False)
        self._qr_session = session
        try:
            cloud = XiaomiCloud(session)
            await cloud.start_qr_login()
            return cloud, session
        except BaseException:
            self._release_qr(session)
            raise

    async def async_step_bluetooth(self, discovery_info: BluetoothServiceInfoBleak) -> ConfigFlowResult:
        if not is_s400(discovery_info):
            return self.async_abort(reason="not_supported")
        await self.async_set_unique_id(discovery_info.address.upper())
        self._abort_if_unique_id_configured()
        self._address = discovery_info.address.upper()
        self.context["title_placeholders"] = {"name": discovery_info.name or self._address}
        if is_pairing(discovery_info):
            return await self.async_step_local_pair()
        return await self.async_step_method()

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            address = user_input[CONF_ADDRESS].strip().upper()
            if not MAC_RE.match(address):
                errors[CONF_ADDRESS] = "invalid_mac"
            else:
                await self.async_set_unique_id(address)
                self._abort_if_unique_id_configured()
                self._address = address
                if any(info.address.upper() == address and is_pairing(info)
                       for info in async_discovered_service_info(self.hass, connectable=True)):
                    return await self.async_step_local_pair()
                return await self.async_step_method()

        current = self._async_current_ids(include_ignore=False)
        # Prefer connectable sightings; the same MAC can also be heard by passive proxies.
        self._discovered.clear()
        for info in (*async_discovered_service_info(self.hass, connectable=False),
                     *async_discovered_service_info(self.hass, connectable=True)):
            addr = info.address.upper()
            if addr not in current and is_s400(info):
                self._discovered[addr] = f"{info.name or 'S400'} ({addr})" + (" [pairing]" if is_pairing(info) else "")

        if self._discovered:
            field = selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=[selector.SelectOptionDict(value=k, label=v) for k, v in self._discovered.items()],
                    custom_value=True,
                    mode=selector.SelectSelectorMode.DROPDOWN,
                )
            )
        else:
            field = str
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema({vol.Required(CONF_ADDRESS): field}),
            errors=errors,
        )

    async def async_step_method(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        self._keys_step = "credentials"
        return self.async_show_menu(step_id="method", menu_options=["local_pair", "cloud", "credentials"])

    async def _async_local_pair(self) -> RegistrationKeys:
        """Register and verify fresh credentials, using HA's own BLE adapters/proxies."""
        assert self._address is not None
        self._local_stage = "discovery"
        active = [
            info for info in async_discovered_service_info(self.hass, connectable=True)
            if info.address.upper() == self._address
        ]
        all_sightings = [
            info for info in async_discovered_service_info(self.hass, connectable=False)
            if info.address.upper() == self._address
        ]
        ready = bool(active) and all(is_pairing(info) for info in active)
        if any(is_s400(info) and info.service_data[MIBEACON_UUID][1] & 1 for info in all_sightings):
            ready = False
        device = bluetooth.async_ble_device_from_address(
            self.hass, self._address, connectable=True
        )
        # Bluetooth discovery is a cached snapshot, not proof of a live advertisement.
        _LOGGER.info(
            "Local pairing discovery: active sightings=%s, any sightings=%s, "
            "pairing-ready=%s, active device available=%s",
            len(active), len(all_sightings), ready, device is not None,
        )
        for info in active or all_sightings:
            data = info.service_data.get(MIBEACON_UUID)
            if data and len(data) >= 5:
                flags = int.from_bytes(data[:2], "little")
                _LOGGER.info(
                    "Local pairing MiBeacon: product=0x%04X, version=%s, registered=%s, "
                    "solicited=%s, connectable=%s",
                    int.from_bytes(data[2:4], "little"), flags >> 12,
                    bool(flags & 0x0100), bool(flags & 0x0200), info.connectable,
                )
            else:
                _LOGGER.info("Local pairing sighting lacks complete MiBeacon service data")
        if not active and not all_sightings:
            self._local_error = "local_pair_not_seen"
            raise AuthError("No matching advertisement in Bluetooth discovery cache")
        if not active or device is None:
            self._local_error = "local_pair_no_adapter"
            raise AuthError("No connectable sighting or active Bluetooth device")
        if self._binding_cloud is not None:
            ready = ready and all(
                is_pairing(info) and info.service_data[MIBEACON_UUID][2:4] == bytes.fromhex("d53b")
                for info in active
            )
        if not ready:
            self._local_error = "local_pair_not_ready"
            raise AuthError("No supported unbound MiBeacon advertisement in active discovery cache")

        async def connect():
            device = bluetooth.async_ble_device_from_address(
                self.hass, self._address, connectable=True
            )
            if device is None:
                _LOGGER.warning("Local pairing %s: active Bluetooth device no longer available", self._local_stage)
                raise AuthError("Scale no longer reachable through an active Bluetooth adapter")
            return await establish_connection(
                BleakClientWithServiceCache, device, "Xiaomi S400",
                ble_device_callback=lambda: bluetooth.async_ble_device_from_address(
                    self.hass, self._address, connectable=True
                ) or device,
                max_attempts=1,
            )

        async def disconnect(client) -> bool:
            try:
                async with asyncio.timeout(5):
                    await client.disconnect()
                return not getattr(client, "is_connected", False)
            except Exception as err:  # noqa: BLE001 - preserve the original failure
                _LOGGER.warning("Local pairing %s cleanup failed (%s)", self._local_stage, type(err).__name__)
                return False

        async with asyncio.timeout(90):
            self._local_stage = "connect_registration"
            client = await connect()
            try:
                self._local_stage = "registration"
                _LOGGER.info("Local pairing connected; beginning registration handshake")
                if self._binding_cloud is None:
                    keys = await register(client)
                else:
                    cloud = self._binding_cloud
                    address = self._address

                    async def authorize(keys: RegistrationKeys) -> tuple[bytes, bytes]:
                        self._binding_started = True
                        return await cloud.provision_s400(self._binding_region, address, keys.token, keys.bindkey)

                    keys = await register(client, authorize=authorize)
                _LOGGER.info("Local pairing registration accepted; verifying persisted credentials next")
            finally:
                disconnected = await disconnect(client)
            if not disconnected:
                raise AuthError("Registration connection did not close")
            # New connection: confirm that the scale actually persisted the token.
            self._local_stage = "connect_verification"
            await asyncio.sleep(0.5)
            client = await connect()
            try:
                self._local_stage = "login_verification"
                await S400Session(client, keys.token).login()
                _LOGGER.info("Local pairing fresh login verified successfully")
            finally:
                await disconnect(client)
        return keys

    async def async_step_local_pair(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Offer experimental local pairing only after explicit user consent."""
        errors: dict[str, str] = {}
        if user_input is not None:
            if user_input.get("existing_keys"):
                return await self.async_step_method()
            if not user_input["confirm"]:
                errors["confirm"] = "pairing_confirmation"
            else:
                self._local_name = user_input.get(CONF_NAME) or "Xiaomi S400"
                self._local_task = self.hass.async_create_task(self._async_local_pair_safe())
                return await self.async_step_local_pair_progress()
        if self._local_error:
            errors["base"] = self._local_error
            self._local_error = None
        return self.async_show_form(
            step_id="local_pair",
            data_schema=vol.Schema({
                vol.Optional(CONF_NAME, default="Xiaomi S400"): str,
                vol.Optional("existing_keys", default=False): bool,
                vol.Required("confirm", default=False): bool,
            }),
            description_placeholders={"address": self._address or ""},
            errors=errors,
        )

    async def _async_local_pair_safe(self) -> RegistrationKeys | None:
        self._local_error = None
        try:
            return await self._async_local_pair()
        except RegistrationError as err:
            self._local_error = (
                "local_pair_server_binding" if err.stage == "server_binding" else "local_pair_registration_failed"
            )
            _LOGGER.warning("Local pairing failed at registration/%s: %s", err.stage, err.reason)
        except Exception as err:  # noqa: BLE001 - do not expose raw backend errors or keys
            stage = self._local_stage
            if self._local_error is None:
                self._local_error = {
                    "discovery": "local_pair_failed",
                    "connect_registration": "local_pair_connect_failed",
                    "registration": "local_pair_registration_failed",
                    "connect_verification": "local_pair_reconnect_failed",
                    "login_verification": "local_pair_login_failed",
                }.get(stage, "local_pair_failed")
            if stage == "login_verification" and isinstance(err, BadTokenError):
                self._local_error = "local_pair_login_bad_token"
            reason = {
                "local_pair_not_seen": "no matching device advertisements in discovery cache",
                "local_pair_no_adapter": "no active adapter/proxy connection candidate",
                "local_pair_not_ready": "no supported unbound advertisement",
                "local_pair_login_bad_token": "new token rejected by HMAC verification",
            }.get(self._local_error, "timeout" if isinstance(err, TimeoutError) else type(err).__name__)
            _LOGGER.warning("Local pairing failed at %s: %s (%s)", stage, reason, self._local_error)
        return None

    async def async_step_local_pair_progress(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        assert self._local_task is not None
        if not self._local_task.done():
            return self.async_show_progress(
                step_id="local_pair_progress", progress_action="local_pairing",
                progress_task=self._local_task,
            )
        return self.async_show_progress_done(next_step_id="local_pair_result")

    async def async_step_local_pair_result(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        assert self._local_task is not None
        keys = self._local_task.result()
        self._local_task = None
        if keys is None:
            if self._local_error == "binding_incomplete":
                return self.async_abort(reason="binding_incomplete")
            if self._local_error == "local_pair_server_binding":
                self._local_error = None
                return await self.async_step_bind_v2()
            self._local_error = self._local_error or "local_pair_failed"
            return await self.async_step_local_pair()
        return self.async_create_entry(
            title=self._local_name,
            data={CONF_ADDRESS: self._address, CONF_NAME: self._local_name,
                  CONF_TOKEN: keys.token.hex(), CONF_BINDKEY: keys.bindkey.hex()},
        )

    async def async_step_bind_v2(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Require separate consent for account binding, even after local pairing consent."""
        errors = {}
        if user_input is not None:
            if not user_input["confirm"]:
                errors["confirm"] = "pairing_confirmation"
            else:
                self._binding_region = user_input["region"]
                try:
                    cloud, session = await self._start_qr()
                except Exception:
                    errors["base"] = "cloud_failed"
                else:
                    self._binding_cloud = cloud
                    self._binding_started = False
                    self._local_task = self.hass.async_create_task(self._async_bind_v2())
                    # Also runs if cancelled before the coroutine starts.
                    self._local_task.add_done_callback(lambda _: self._release_qr(session))
                    return await self.async_step_bind_qr()
        return self.async_show_form(
            step_id="bind_v2", errors=errors,
            description_placeholders={"address": self._address or ""},
            data_schema=vol.Schema({
                vol.Required("region"): selector.SelectSelector(selector.SelectSelectorConfig(options=SERVERS)),
                vol.Required("confirm", default=False): bool,
            }),
        )

    async def _async_bind_v2(self) -> RegistrationKeys | None:
        assert self._binding_cloud is not None
        try:
            try:
                await self._binding_cloud.wait_for_scan()
            except Exception:
                self._local_error = "cloud_failed"
                return None
            keys = await self._async_local_pair_safe()
            if keys is None and self._binding_started:
                self._local_error = "binding_incomplete"
            return keys
        finally:
            self._binding_cloud = None

    async def async_step_bind_qr(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        assert self._local_task is not None
        if self._local_task.done():
            return self.async_show_progress_done(next_step_id="local_pair_result")
        assert self._binding_cloud is not None
        return self.async_show_progress(
            step_id="bind_qr", progress_action="bind_scan", progress_task=self._local_task,
            description_placeholders={"qr": self._binding_cloud.qr_image_url, "url": self._binding_cloud.login_url},
        )

    # ---- Xiaomi cloud QR login -------------------------------------------

    async def async_step_cloud(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if self._cloud_task is None:
            try:
                self._cloud, session = await self._start_qr()
            except Exception as err:
                _LOGGER.warning("Xiaomi cloud login failed (%s)", type(err).__name__)
                self._cloud_error = "cloud_failed"
                return await self.async_step_cloud_result()
            self._cloud_task = self.hass.async_create_task(self._async_cloud_fetch())
            self._cloud_task.add_done_callback(lambda _: self._release_qr(session))
        if not self._cloud_task.done():
            assert self._cloud is not None
            return self.async_show_progress(
                step_id="cloud",
                progress_action="scan_qr",
                progress_task=self._cloud_task,
                description_placeholders={"qr": self._cloud.qr_image_url, "url": self._cloud.login_url},
            )
        return self.async_show_progress_done(next_step_id="cloud_result")

    async def _async_cloud_fetch(self) -> None:
        assert self._cloud is not None and self._address is not None
        try:
            await self._cloud.wait_for_scan()
            devices: list[CloudDevice] = []
            match: CloudDevice | None = None
            for server in SERVERS:  # stop at the first region that has the scale
                devices += await self._cloud.find_devices([server])
                if match := next((d for d in devices if d.mac == self._address and d.token), None):
                    break
        except Exception as err:  # noqa: BLE001 - always end the progress step, never leave it spinning
            _LOGGER.warning("Xiaomi cloud login failed (%s)", type(err).__name__)
            self._cloud_error = "cloud_failed"
            return
        if match is None:
            _LOGGER.warning(
                "Scale %s not in this Xiaomi account; found %s",
                self._address, [(d.model, d.mac) for d in devices],
            )
            self._cloud_error = "cloud_not_found"
            return
        self._prefill = {CONF_TOKEN: match.token, CONF_BINDKEY: match.bindkey, CONF_NAME: match.name}

    async def async_step_cloud_result(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Continue to the keys form, filled in from the cloud (or with an error to enter them by hand)."""
        self._cloud_task = None
        self._cloud = None
        return await getattr(self, f"async_step_{self._keys_step}")()

    def _cloud_errors(self) -> dict[str, str]:
        errors = {"base": self._cloud_error} if self._cloud_error else {}
        self._cloud_error = None
        return errors

    async def async_step_credentials(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            token, bindkey = _validate_keys(user_input, errors)
            if not errors:
                name = user_input.get(CONF_NAME) or "Xiaomi S400"
                return self.async_create_entry(
                    title=name,
                    data={CONF_ADDRESS: self._address, CONF_NAME: name, CONF_TOKEN: token, CONF_BINDKEY: bindkey},
                )
        if user_input is None:
            errors = self._cloud_errors()
        return self.async_show_form(
            step_id="credentials",
            data_schema=self.add_suggested_values_to_schema(
                vol.Schema(
                    {
                        vol.Required(CONF_TOKEN): _secret(),
                        vol.Optional(CONF_BINDKEY): _secret(),
                        vol.Optional(CONF_NAME, default="Xiaomi S400"): str,
                    }
                ),
                user_input or self._prefill,
            ),
            description_placeholders={"address": self._address or ""},
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        self._address = self._get_reauth_entry().data[CONF_ADDRESS]
        self._keys_step = "reauth_confirm"
        return self.async_show_menu(step_id="reauth", menu_options=["cloud", "reauth_confirm"])

    async def async_step_reauth_confirm(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                token = normalize_token(user_input[CONF_TOKEN])
            except ValueError:
                errors[CONF_TOKEN] = "invalid_token"
            else:
                return self.async_update_and_abort(
                    self._get_reauth_entry(), data_updates={CONF_TOKEN: token}
                )
        if user_input is None:
            errors = self._cloud_errors()
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=self.add_suggested_values_to_schema(
                vol.Schema({vol.Required(CONF_TOKEN): _secret()}), self._prefill
            ),
            errors=errors,
        )

    async def async_step_reconfigure(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        self._address = self._get_reconfigure_entry().data[CONF_ADDRESS]
        self._keys_step = "reconfigure_keys"
        return self.async_show_menu(step_id="reconfigure", menu_options=["cloud", "reconfigure_keys", "firmware_check"])

    async def async_step_firmware_check(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Optional account-authenticated model catalog lookup, never required for BLE."""
        errors = {}
        if user_input is not None:
            self._fw_model = user_input["firmware_model"]
            self._fw_region = user_input["firmware_region"]
            try:
                self._fw_cloud, session = await self._start_qr()
            except Exception:
                errors["base"] = "firmware_check_failed"
            else:
                self._fw_task = self.hass.async_create_task(self._async_firmware_check())
                self._fw_task.add_done_callback(lambda _: self._release_qr(session))
                return await self.async_step_firmware_progress()
        if self._fw_error:
            errors["base"] = "firmware_check_failed"
            self._fw_error = False
        return self.async_show_form(
            step_id="firmware_check",
            data_schema=vol.Schema({
                vol.Required("firmware_model"): selector.SelectSelector(selector.SelectSelectorConfig(
                    options=["yunmai.scales.ms103", "yunmai.scales.ms104", "yunmai.scales.ms107", "xiaomi.scales.ms110"]
                )),
                vol.Required("firmware_region", default="de"): selector.SelectSelector(
                    selector.SelectSelectorConfig(options=SERVERS)),
            }),
            errors=errors,
        )

    async def _async_firmware_check(self) -> str | None:
        assert self._fw_cloud is not None
        try:
            await self._fw_cloud.wait_for_scan()
            return await self._fw_cloud.latest_firmware(self._fw_region, self._fw_model)
        except Exception:  # noqa: BLE001
            return None

    async def async_step_firmware_progress(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        assert self._fw_task is not None and self._fw_cloud is not None
        if not self._fw_task.done():
            return self.async_show_progress(
                step_id="firmware_progress", progress_action="firmware_qr",
                progress_task=self._fw_task,
                description_placeholders={"qr": self._fw_cloud.qr_image_url, "url": self._fw_cloud.login_url},
            )
        return self.async_show_progress_done(next_step_id="firmware_result")

    async def async_step_firmware_result(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        assert self._fw_task is not None
        latest = self._fw_task.result()
        self._fw_task = None
        self._fw_cloud = None
        if latest is None:
            self._fw_error = True
            return await self.async_step_firmware_check()
        return self.async_update_and_abort(
            self._get_reconfigure_entry(),
            data_updates={"latest_firmware": latest, "firmware_model": self._fw_model,
                          "firmware_checked_at": date.today().isoformat()},
            reason="firmware_checked",
        )

    async def async_step_reconfigure_keys(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            token, bindkey = _validate_keys(user_input, errors)
            if not errors:
                return self.async_update_and_abort(
                    self._get_reconfigure_entry(), data_updates={CONF_TOKEN: token, CONF_BINDKEY: bindkey}
                )
        entry = self._get_reconfigure_entry()
        if user_input is None:
            errors = self._cloud_errors()
        return self.async_show_form(
            step_id="reconfigure_keys",
            data_schema=self.add_suggested_values_to_schema(
                vol.Schema({vol.Required(CONF_TOKEN): _secret(), vol.Optional(CONF_BINDKEY): _secret()}),
                self._prefill or {CONF_TOKEN: entry.data.get(CONF_TOKEN), CONF_BINDKEY: entry.data.get(CONF_BINDKEY)},
            ),
            errors=errors,
        )


def _validate_keys(user_input: dict[str, Any], errors: dict[str, str]) -> tuple[str | None, str | None]:
    token = bindkey = None
    try:
        token = normalize_token(user_input[CONF_TOKEN])
    except ValueError:
        errors[CONF_TOKEN] = "invalid_token"
    try:
        bindkey = normalize_bindkey(user_input.get(CONF_BINDKEY))
    except ValueError:
        errors[CONF_BINDKEY] = "invalid_bindkey"
    return token, bindkey


def _person_schema(defaults: Mapping[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Optional(
                CONF_PERSON_ENTITY, default=defaults.get(CONF_PERSON_ENTITY) or vol.UNDEFINED
            ): selector.EntitySelector(selector.EntitySelectorConfig(domain="person")),
            vol.Optional(CONF_NAME, default=defaults.get(CONF_NAME, vol.UNDEFINED)): str,
            vol.Required(CONF_PROFILE_ID, default=defaults.get(CONF_PROFILE_ID, 1)): selector.NumberSelector(
                selector.NumberSelectorConfig(min=1, max=16, step=1, mode=selector.NumberSelectorMode.BOX)
            ),
            vol.Required(CONF_SEX, default=defaults.get(CONF_SEX, "male")): selector.SelectSelector(
                selector.SelectSelectorConfig(options=["male", "female"], translation_key="sex")
            ),
            vol.Required(CONF_BIRTHDAY, default=defaults.get(CONF_BIRTHDAY, vol.UNDEFINED)): selector.TextSelector(
                # The browser's own date input: the year can be typed, unlike HA's month-by-month picker.
                selector.TextSelectorConfig(type=selector.TextSelectorType.DATE)
            ),
            vol.Required(CONF_HEIGHT, default=defaults.get(CONF_HEIGHT, 175)): selector.NumberSelector(
                selector.NumberSelectorConfig(
                    min=80, max=230, step=1, unit_of_measurement="cm", mode=selector.NumberSelectorMode.BOX
                )
            ),
        }
    )


class PersonSubentryFlow(ConfigSubentryFlow):
    """Add or edit a person mapped to a scale profile id."""

    def _validate(
        self, user_input: dict[str, Any], exclude: str | None
    ) -> tuple[str, dict[str, Any], dict[str, str]]:
        person_entity = user_input.get(CONF_PERSON_ENTITY) or None
        name = (user_input.get(CONF_NAME) or "").strip()
        if not name and person_entity and (state := self.hass.states.get(person_entity)):
            name = state.name
        data = {
            CONF_PERSON_ENTITY: person_entity,
            CONF_PROFILE_ID: int(user_input[CONF_PROFILE_ID]),
            CONF_SEX: user_input[CONF_SEX],
            CONF_BIRTHDAY: user_input[CONF_BIRTHDAY],
            CONF_HEIGHT: int(user_input[CONF_HEIGHT]),
        }
        errors: dict[str, str] = {}
        try:
            born = date.fromisoformat(str(data[CONF_BIRTHDAY]).strip())
        except ValueError:
            errors[CONF_BIRTHDAY] = "invalid_birthday"
        else:
            if not date(1900, 1, 1) <= born < date.today():
                errors[CONF_BIRTHDAY] = "invalid_birthday"
            data[CONF_BIRTHDAY] = born.isoformat()
        if not name:
            errors[CONF_NAME] = "name_required"
        for sub in self._get_entry().subentries.values():
            if sub.subentry_id != exclude and sub.data.get(CONF_PROFILE_ID) == data[CONF_PROFILE_ID]:
                errors[CONF_PROFILE_ID] = "profile_in_use"
        return name, data, errors

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> SubentryFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            name, data, errors = self._validate(user_input, None)
            if not errors:
                return self.async_create_entry(title=name, data=data)
        return self.async_show_form(step_id="user", data_schema=_person_schema(user_input or {}), errors=errors)

    async def async_step_reconfigure(self, user_input: dict[str, Any] | None = None) -> SubentryFlowResult:
        subentry = self._get_reconfigure_subentry()
        errors: dict[str, str] = {}
        if user_input is not None:
            name, data, errors = self._validate(user_input, subentry.subentry_id)
            if not errors:
                return self.async_update_and_abort(self._get_entry(), subentry, title=name, data=data)
        defaults = user_input or {CONF_NAME: subentry.title, **subentry.data}
        return self.async_show_form(step_id="reconfigure", data_schema=_person_schema(defaults), errors=errors)


class S400OptionsFlow(OptionsFlow):
    """Choose between live weight and the scale's own evaluation after each weigh-in."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(data=user_input)
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_MODE, default=self.config_entry.options.get(CONF_MODE, MODE_LIVE)):
                        selector.SelectSelector(
                            selector.SelectSelectorConfig(
                                options=[MODE_LIVE, MODE_AFTER], translation_key="mode",
                                mode=selector.SelectSelectorMode.LIST,
                            )
                        ),
                }
            ),
        )
