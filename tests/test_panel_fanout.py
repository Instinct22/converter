import ssl
from unittest.mock import Mock

import httpx
import pytest

from app.models import Node
from app.util import flatten_logs, run_parallel
from app.xui import XuiClient, XuiError


def test_panel_connect_wait_is_shorter_than_the_read():
    node = Node(name='x', panel_url='https://example.invalid', api_token='token')
    with XuiClient(node, timeout=20) as xui:
        assert xui.client.timeout.connect == 3.0
        assert xui.client.timeout.read == 20.0


def test_status_probe_warns_before_the_served_certificate_expires(monkeypatch):
    expiry = 'Dec  1 06:07:44 2026 GMT'
    deadline = ssl.cert_time_to_seconds(expiry)
    remaining = 48 * 3600
    node = Node(name='AT', panel_url='https://example.invalid', api_token='token')
    stream = Mock()
    stream.get_extra_info.return_value.getpeercert.return_value = {'notAfter': expiry}
    request = httpx.Request('GET', node.panel_url + '/panel/api/server/status')
    response = httpx.Response(200, request=request, extensions={'network_stream': stream})
    with XuiClient(node) as xui:
        monkeypatch.setattr('app.xui.time.time', lambda: deadline - remaining)
        xui._check_certificate_expiry(response)
        assert '01.12.2026 06:07 UTC' in xui.certificate_warning
        remaining += 1
        xui._check_certificate_expiry(response)
        assert not xui.certificate_warning


def test_expired_panel_certificate_is_identified_without_retrying(monkeypatch):
    node = Node(name='AT', panel_url='https://example.invalid', api_token='token')
    expired = ssl.SSLCertVerificationError('certificate has expired')
    expired.verify_code = 10
    error = httpx.ConnectError('handshake failed')
    error.__cause__ = expired
    with XuiClient(node) as xui:
        get = Mock(side_effect=error)
        monkeypatch.setattr(xui.client, 'get', get)
        for _ in range(2):
            with pytest.raises(XuiError, match='Истёк TLS-сертификат панели'):
                xui.server_status()
        get.assert_called_once()


def test_parallel_keeps_order_and_keeps_going_after_an_error():
    def work(item):
        if item == 'bad':
            raise RuntimeError('нет связи')
        return item

    assert run_parallel(['a', 'bad', 'c'], work)[0] == 'a'
    assert run_parallel(['a', 'bad', 'c'], work)[2] == 'c'
    failed = run_parallel(['a', 'bad', 'c'], work)[1]
    assert isinstance(failed, RuntimeError)
    assert flatten_logs(run_parallel(['a', 'bad'], work)) == ['a', 'нет связи']
