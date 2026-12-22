"""Cloud transport and binding failure regression tests using synthetic data."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from custom_components.xiaomi_s400.cloud import CloudError, XiaomiCloud, _login_url


@pytest.mark.parametrize("url", [
    "http://account.xiaomi.com/login",
    "https://account.xiaomi.com.invalid/login",
    "https://user@account.xiaomi.com/login",
    "https://account.xiaomi.com:8443/login",
    "https://account.xiaomi.com/login)\\n",
])
def test_untrusted_login_url(url):
    with pytest.raises(CloudError):
        _login_url(url)


async def test_cloud_request_uses_body_and_rejects_redirects(caplog):
    session = MagicMock()
    session.post.return_value.__aenter__.return_value.status = 307
    cloud = XiaomiCloud(session)
    cloud._user_id = "123"
    cloud._ssecurity = "c3ludGhldGlj"
    cloud._service_token = "test-cookie"
    assert await cloud._call("de", "/device/bltapplydid", {}) is None
    args, kwargs = session.post.call_args
    assert args[0] == "https://de.api.io.mi.com/app/device/bltapplydid"
    assert "params" not in kwargs and "ssecurity" in kwargs["data"]
    assert kwargs["allow_redirects"] is False
    assert cloud._ssecurity not in caplog.text and cloud._service_token not in caplog.text
    with pytest.raises(CloudError):
        await cloud._call("invalid/", "/device/bltapplydid", {})
    assert session.post.call_count == 1


async def test_login_rejects_unexpected_callback():
    session = MagicMock()
    response = session.get.return_value.__aenter__.return_value
    response.status = 200
    response.text = AsyncMock(return_value='{"userId":1,"ssecurity":"dummy","location":"https://example.invalid/"}')
    cloud = XiaomiCloud(session)
    cloud._lp_url = "https://account.xiaomi.com/pass/lp"
    with pytest.raises(CloudError):
        await cloud.wait_for_scan()
    assert session.get.call_count == 1


@pytest.mark.parametrize("result", [
    {"code": False, "result": {"did": "blt.test"}},
    {"code": 0, "result": {"did": "blt.example\\x00"}},
    {"code": 0, "result": {"did": "blt. space"}},
    {"code": 1},
])
async def test_invalid_allocation_stops_before_binding(result):
    cloud = XiaomiCloud(MagicMock())
    cloud._call = AsyncMock(return_value=result)
    with pytest.raises(CloudError):
        await cloud.provision_s400("de", "AA:BB:CC:DD:EE:FF", bytes(12), bytes(16))
    assert cloud._call.await_count == 1
