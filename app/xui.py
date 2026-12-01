from __future__ import annotations

import ipaddress
import json
import re
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from app.models import Node


class XuiError(RuntimeError):
    pass


def normalize_panel_url(url: str) -> str:
    value = (url or '').strip().rstrip('/')
    if value.lower().endswith('/panel'):
        value = value[: -len('/panel')].rstrip('/')
    return value


def public_host_from_url(url: str) -> str:
    parsed = urlparse(normalize_panel_url(url))
    return parsed.hostname or ''


def require_panel_transport(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme == 'https' and parsed.hostname:
        return
    if parsed.scheme == 'http':
        if parsed.hostname == 'localhost':
            return
        try:
            if ipaddress.ip_address(parsed.hostname or '').is_loopback:
                return
        except ValueError:
            pass
    raise XuiError('Для панели требуется HTTPS с доверенным сертификатом или локальный HTTP-туннель')


def panel_tls_context():
    import os
    import certifi
    from app.settings import DATA_DIR

    context = ssl.create_default_context(cafile=os.environ.get('SSL_CERT_FILE') or certifi.where())
    additional = DATA_DIR / 'panel-ca.pem'
    if additional.is_file():
        context.load_verify_locations(cafile=str(additional))
    return context


def panel_timeout(read: float) -> httpx.Timeout:
    """Соединение короткое: молчащий адрес не держит общий опрос десятки секунд."""
    limit = max(float(read), 1.0)
    return httpx.Timeout(connect=3.0, read=limit, write=min(limit, 10.0), pool=3.0)


def clean_version(value: Any) -> str:
    """Версия в человеческом виде: панели заглушают пустое значение всяким мусором."""
    text = str(value or '').strip()
    if text.lower() in {'', 'n/a', 'na', 'none', 'null', 'unknown', 'неизвестно'}:
        return ''
    return text[:40]


def version_tuple(value: Any) -> tuple[int, ...]:
    """Версия в виде кортежа чисел: '3.11.0' -> (3, 11, 0), '26.10.21' -> (26, 10, 21)."""
    parts: list[int] = []
    for chunk in re.split(r'[^0-9]+', str(value or '').strip()):
        if chunk:
            parts.append(int(chunk))
    return tuple(parts)


def version_newer(candidate: Any, base: Any) -> bool:
    """Строго новее ли candidate, чем base (с учётом '3.11' == '3.11.0')."""
    a, b = version_tuple(candidate), version_tuple(base)
    if not a or not b:
        # Одну из версий разобрать не удалось: считаем новее только если строки различаются.
        return bool(str(candidate or '')) and str(candidate or '') != str(base or '')
    size = max(len(a), len(b))
    a = a + (0,) * (size - len(a))
    b = b + (0,) * (size - len(b))
    return a > b


def version_equal(a: Any, b: Any) -> bool:
    """Одинаковые ли версии с точки зрения чисел ('3.11' == '3.11.0')."""
    return not version_newer(a, b) and not version_newer(b, a)


def versions_from_status(obj: Any) -> tuple[str, str]:
    """(панель 3x-ui, ядро Xray) из ответа /panel/api/server/status.

    Раскладка менялась от релиза к релизу: свежие панели кладут версию панели в
    panelVersion, а ядро — в xray.version. В 2.5.x версии панели в этом ответе
    нет вовсе, а ядро лежало то в xray.version, то в плоском xrayVersion.
    """
    if not isinstance(obj, dict):
        return '', ''
    xray = obj.get('xray') if isinstance(obj.get('xray'), dict) else {}
    panel = clean_version(obj.get('panelVersion'))
    core = clean_version(xray.get('version')) or clean_version(obj.get('xrayVersion'))
    return panel, core


class XuiClient:
    def __init__(self, node: Node, timeout: float = 12.0) -> None:
        self.node = node
        self.base = normalize_panel_url(node.panel_url)
        require_panel_transport(self.base)
        url = httpx.URL(self.base)
        self.origin = (url.scheme, url.host, url.port)
        self.unreachable = False
        self.connection_error = 'нет связи с панелью'
        self.certificate_warning = ''
        headers = {'Accept': 'application/json'}
        token = (node.api_token or '').strip()
        if token:
            headers['Authorization'] = f'Bearer {token}'
        self.client = httpx.Client(
            timeout=panel_timeout(timeout),
            verify=panel_tls_context(),
            follow_redirects=True,
            event_hooks={'request': [self._check_destination], 'response': [self._check_certificate_expiry]},
            headers=headers,
        )
        self._logged_in = bool(token)

    def _check_destination(self, request: httpx.Request) -> None:
        url = request.url
        if (url.scheme, url.host, url.port) != self.origin:
            raise XuiError('Панель перенаправляет запрос на другой адрес')

    def _check_certificate_expiry(self, response: httpx.Response) -> None:
        if not response.request.url.path.endswith('/panel/api/server/status'):
            return
        stream = response.extensions.get('network_stream')
        tls = stream.get_extra_info('ssl_object') if stream else None
        expires = (tls.getpeercert() or {}).get('notAfter') if tls else None
        expires_at = ssl.cert_time_to_seconds(expires) if expires else None
        if expires_at is not None and expires_at - time.time() <= 48 * 3600:
            deadline = datetime.fromtimestamp(expires_at, timezone.utc)
            self.certificate_warning = f'TLS-сертификат панели истекает {deadline:%d.%m.%Y %H:%M} UTC'
        else:
            self.certificate_warning = ''

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> XuiClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def login(self) -> None:
        if self._logged_in:
            return
        token = (self.node.api_token or '').strip()
        if token:
            self._logged_in = True
            return
        raise XuiError('у сервера нет API Token')

    def call(
        self,
        path: str,
        data: Any = None,
        method: str | None = None,
        form: bool = False,
    ) -> dict[str, Any]:
        if self.unreachable:
            raise XuiError(self.connection_error)
        self.login()
        url = f'{self.base}{path}'
        verb = method or ('POST' if data is not None else 'GET')
        try:
            if verb == 'GET':
                r = self.client.get(url)
            elif form:
                fields = data if isinstance(data, dict) else {}
                r = self.client.post(url, data={key: '' if value is None else str(value) for key, value in fields.items()})
            else:
                r = self.client.post(url, json=data if data is not None else {})
        except httpx.TransportError as exc:
            self.unreachable = True
            cause = exc
            while cause is not None:
                if isinstance(cause, ssl.SSLCertVerificationError):
                    self.connection_error = ('Истёк TLS-сертификат панели' if cause.verify_code == 10
                                             else f'Ошибка TLS-сертификата панели: {cause.verify_message}')
                    break
                cause = cause.__cause__ or cause.__context__
            raise XuiError(self.connection_error) from exc
        body = _as_json(r)
        if r.status_code == 404 and not body and path.startswith('/panel/api/'):
            if path.endswith('/scanRealityTarget'):
                raise XuiError('панель не умеет проверку цели')
            raise XuiError(
                'панель не приняла API Token. В 3x-ui 3.5 нужен токен из '
                'Settings → Security → API Token'
            )
        if r.status_code >= 400 and not body:
            raise XuiError(f'{path} HTTP {r.status_code}')
        return body

    def scan_reality_target(self, target: str, sni: str = '') -> dict[str, Any]:
        body = self.call(
            '/panel/api/server/scanRealityTarget',
            {'target': target, 'sni': sni, 'xver': '0', 'allowPrivate': 'false'},
            form=True,
        )
        obj = body.get('obj')
        if body.get('success') and isinstance(obj, dict):
            return obj
        status = body.get('status')
        if status == 404:
            raise XuiError('панель не умеет проверку цели')
        raise XuiError(_xui_msg(body, 'проверка цели не удалась'))

    def panel_settings(self) -> dict[str, Any]:
        body = self.call('/panel/api/setting/all', {})
        if body.get('success') and isinstance(body.get('obj'), dict):
            return body['obj']
        raise XuiError(_xui_msg(body, 'setting/all failed'))

    def update_settings(self, settings: dict[str, Any]) -> None:
        body = self.call('/panel/api/setting/update', settings)
        if not body.get('success'):
            raise XuiError(_xui_msg(body, 'настройки панели не сохранились'))

    def inbounds(self) -> list[dict[str, Any]]:
        for method, data in (('GET', None), ('POST', {})):
            body = self.call('/panel/api/inbounds/list', data=data, method=method)
            if body.get('success'):
                rows = body.get('obj')
                if not isinstance(rows, list):
                    raise XuiError('Панель вернула некорректный список входов')
                seen = set()
                for row in rows:
                    try:
                        if not isinstance(row, dict):
                            raise ValueError
                        inbound_id = int(str(row['id']))
                        port = int(str(row['port']))
                        if inbound_id <= 0 or inbound_id in seen or not 1 <= port <= 65535:
                            raise ValueError
                        for key in ('settings', 'streamSettings'):
                            if row.get(key) and not isinstance(as_obj(row[key]), dict):
                                raise ValueError
                        seen.add(inbound_id)
                    except (KeyError, TypeError, ValueError) as exc:
                        raise XuiError('Панель вернула повреждённую запись входа') from exc
                return rows
        raise XuiError('inbounds/list failed')

    def add_inbound(self, spec: dict[str, Any]) -> dict[str, Any]:
        body = self.call('/panel/api/inbounds/add', spec)
        if not body.get('success'):
            raise XuiError(body.get('msg') or 'add inbound failed')
        return body

    def del_inbound(self, inbound_id: int) -> dict[str, Any]:
        body = self.call(f'/panel/api/inbounds/del/{inbound_id}', {})
        if not body.get('success'):
            raise XuiError(_xui_msg(body, 'del inbound failed'))
        return body

    def restart_xray(self) -> dict[str, Any]:
        body = self.call('/panel/api/server/restartXrayService', {})
        if body.get('success') is False:
            raise XuiError(body.get('msg') or 'restart xray failed')
        return body

    def get_panel_update_info(self) -> dict[str, Any]:
        """{channel, currentVersion, latestVersion} — сама нода сверяется с GitHub.

        obj может лежать под ключом obj, а может быть разложен плоско — панели
        разнятся. Возвращаем словарь с этими ключами, что бы ни пришла раскладка.
        """
        body = self.call('/panel/api/server/getPanelUpdateInfo', method='GET')
        obj = body.get('obj')
        if body.get('success') is False:
            raise XuiError(_version_error(body))
        if isinstance(obj, dict):
            return obj
        return body

    def update_panel(self) -> str:
        """Запускает self-update панели (обновление до latest), возвращает runId (может быть '')."""
        body = self.call('/panel/api/server/updatePanel', {})
        if not body.get('success'):
            raise XuiError(_version_error(body))
        obj = body.get('obj')
        if isinstance(obj, str):
            return obj
        if isinstance(obj, dict):
            return str(obj.get('runId') or obj.get('id') or '')
        return ''

    def install_xray(self, version: str) -> dict[str, Any]:
        """Ставит/обновляет ядро Xray на указанную версию (перезапускает Xray)."""
        body = self.call(f'/panel/api/server/installXray/{_path_id(version)}', {})
        if not body.get('success'):
            raise XuiError(_version_error(body))
        return body

    def get_xray_versions(self) -> list[str]:
        """Доступные версии ядра Xray (кэш на ноде ~15 мин). Первая — latest."""
        body = self.call('/panel/api/server/getXrayVersion', method='GET')
        if body.get('success') is False:
            raise XuiError(_version_error(body))
        obj = body.get('obj')
        if isinstance(obj, list):
            return [clean_version(item) for item in obj if clean_version(item)]
        if isinstance(obj, str) and clean_version(obj):
            return [clean_version(obj)]
        return []

    def server_logs(self, count: int = 80) -> str:
        chunks: list[str] = []
        for path, method, data in (
            ('/panel/api/server/status', 'GET', None),
            (f'/panel/api/server/logs/{int(count)}', 'GET', None),
            (f'/panel/api/server/log/{int(count)}', 'GET', None),
            ('/panel/api/server/xrayLogs', 'POST', {}),
        ):
            try:
                body = self.call(path, data=data, method=method)
            except XuiError as exc:
                chunks.append(f'{path}: {exc}')
                continue
            text = body.get('obj')
            if isinstance(text, (dict, list)):
                text = json.dumps(text, ensure_ascii=False)[:2000]
            chunks.append(f'## {path}\n{text or json.dumps(body, ensure_ascii=False)[:1500]}')
        return '\n'.join(chunks)

    def add_client(
        self,
        inbound_ids: int | list[int],
        client: dict[str, Any],
    ) -> dict[str, Any]:
        ids = _as_ids(inbound_ids)
        body = self.call(
            '/panel/api/clients/add',
            {'client': client, 'inboundIds': ids},
        )
        if body.get('success'):
            return body
        if _is_missing_route(body):
            last: dict[str, Any] = {}
            for inbound_id in ids:
                last = self.call(
                    '/panel/api/inbounds/addClient',
                    {
                        'id': inbound_id,
                        'settings': json.dumps({'clients': [client]}),
                    },
                )
                if not last.get('success'):
                    raise XuiError(_xui_msg(last, 'addClient failed'))
            return last
        raise XuiError(_xui_msg(body, 'addClient failed'))

    def update_client(
        self,
        email: str,
        client: dict[str, Any],
        inbound_id: int | None = None,
    ) -> dict[str, Any]:
        body = self.call(f'/panel/api/clients/update/{_path_id(email)}', client)
        if body.get('success'):
            return body
        uuid = str(client.get('id') or '')
        if inbound_id is not None and uuid and _is_missing_route(body):
            payload = {'id': inbound_id, 'settings': json.dumps({'clients': [client]})}
            body = self.call(f'/panel/api/inbounds/updateClient/{uuid}', payload)
            if body.get('success'):
                return body
        raise XuiError(_xui_msg(body, 'updateClient failed'))

    def attach_client(self, email: str, inbound_ids: int | list[int]) -> dict[str, Any]:
        ids = _as_ids(inbound_ids)
        body = self.call(
            f'/panel/api/clients/{_path_id(email)}/attach',
            {'inboundIds': ids},
        )
        if body.get('success'):
            return body
        if _is_missing_route(body):
            return {'success': True, 'msg': 'attach skipped'}
        raise XuiError(_xui_msg(body, 'attach failed'))

    def list_clients(self) -> list[dict[str, Any]]:
        body = self.call('/panel/api/clients/list')
        if body.get('success'):
            obj = body.get('obj')
            if isinstance(obj, dict):
                obj = obj.get('clients', obj.get('list'))
            if not isinstance(obj, list) or not all(isinstance(row, dict) for row in obj):
                raise XuiError('Панель вернула повреждённый список клиентов')
            if any(not email_from_client_row(row) for row in obj):
                raise XuiError('В списке клиентов панели отсутствует email')
            return obj
        if not _is_missing_route(body):
            raise XuiError(_xui_msg(body, 'clients/list failed'))
        collected: list[dict[str, Any]] = []
        for inbound in self.inbounds():
            settings = as_obj(inbound.get('settings'))
            if not isinstance(settings, dict) or not isinstance(settings.get('clients', []), list):
                raise XuiError('Панель вернула повреждённые настройки клиентов')
            if inbound.get('protocol') in {'vless', 'vmess', 'trojan'} and 'clients' not in settings:
                raise XuiError('В настройках входа отсутствует список клиентов')
            for item in settings.get('clients', []):
                if not isinstance(item, dict) or not email_from_client_row(item):
                    raise XuiError('Панель вернула повреждённую запись клиента')
                collected.append({'client': item, 'legacy_inbound_id': inbound['id']})
        return collected

    def clients_by_sub(self, sub_id: str) -> list[dict[str, Any]]:
        body = self.call(f'/panel/api/clients/get/subId/{_path_id(sub_id)}')
        if not body.get('success'):
            return []
        obj = body.get('obj')
        if isinstance(obj, list):
            return [item for item in obj if isinstance(item, dict)]
        if isinstance(obj, dict):
            return [obj]
        return []

    def del_client(self, inbound_id: int, client_uuid: str, email: str = '') -> dict[str, Any]:
        if email:
            body = self.call(f'/panel/api/clients/del/{_path_id(email)}', {})
            if body.get('success'):
                return body
            if not _is_missing_route(body):
                msg = _xui_msg(body, 'delClient failed')
                if _is_absent(msg):
                    return {'success': True, 'msg': 'already gone'}
                raise XuiError(msg)
        if not inbound_id:
            raise XuiError('Панель требует ID входа для удаления клиента')
        body = self.call(f'/panel/api/inbounds/{inbound_id}/delClient/{_path_id(client_uuid)}', {})
        if body.get('success'):
            return body
        if email:
            body = self.call(
                f'/panel/api/inbounds/{inbound_id}/delClient/{_path_id(email)}',
                {},
            )
        if not body.get('success'):
            msg = _xui_msg(body, 'delClient failed')
            if _is_absent(msg):
                return {'success': True, 'msg': 'already gone'}
            raise XuiError(msg)
        return body

    def server_status(self) -> dict[str, Any]:
        body = self.call('/panel/api/server/status')
        if not body.get('success'):
            raise XuiError(body.get('msg') or 'status failed')
        return body.get('obj') or {}

    def get_inbound(self, inbound_id: int) -> dict[str, Any]:
        body = self.call(f'/panel/api/inbounds/get/{inbound_id}')
        if not body.get('success'):
            raise XuiError(body.get('msg') or 'get inbound failed')
        obj = body.get('obj') or {}
        return obj if isinstance(obj, dict) else {}

    def update_inbound(self, inbound_id: int, spec: dict[str, Any]) -> dict[str, Any]:
        body = self.call(f'/panel/api/inbounds/update/{inbound_id}', spec)
        if not body.get('success'):
            raise XuiError(body.get('msg') or 'update inbound failed')
        return body

    def last_online(self) -> dict:
        for path in ('/panel/api/clients/lastOnline', '/panel/api/inbounds/lastOnline'):
            body = self.call(path, {})
            if body.get('success') and isinstance(body.get('obj'), dict):
                return body['obj']
            if body.get('status') in {401, 403}:
                break
        return {}

    def onlines(self) -> list[str]:
        # 3x-ui 2.6+ отдаёт онлайн с /clients/onlines. Старый /inbounds/onlines
        # на этих панелях отвечает 404, и обзор видел всех офлайн.
        for path in ('/panel/api/clients/onlines', '/panel/api/inbounds/onlines'):
            for method, data in (('POST', {}), ('GET', None)):
                try:
                    body = self.call(path, data=data, method=method)
                except XuiError:
                    continue
                emails = online_emails(body)
                if emails is not None:
                    return emails
        return []


def online_emails(body: Any) -> list[str] | None:
    """Email клиентов в сети. None — этот ответ не про онлайн."""
    if not isinstance(body, dict) or not body.get('success'):
        return None
    obj = body.get('obj')
    if obj is None:
        return []
    if isinstance(obj, list):
        emails: list[str] = []
        for item in obj:
            if isinstance(item, str) and item.strip():
                emails.append(item.strip())
            elif isinstance(item, dict):
                email = str(item.get('email') or '').strip()
                if email:
                    emails.append(email)
        return emails
    if isinstance(obj, dict):
        nested = obj.get('emails') or obj.get('obj')
        if isinstance(nested, list):
            return [str(item).strip() for item in nested if str(item).strip()]
    return None


def _as_ids(inbound_ids: int | list[int]) -> list[int]:
    if isinstance(inbound_ids, int):
        return [inbound_ids]
    return [int(item) for item in inbound_ids]


def _path_id(value: str) -> str:
    return quote(str(value or ''), safe='')


def _is_missing_route(body: dict[str, Any]) -> bool:
    return bool(body.get('raw')) and int(body.get('status') or 0) in {404, 405}


def _is_absent(msg: str) -> bool:
    low = (msg or '').lower()
    return 'not found' in low or 'does not exist' in low or 'no client' in low


def _version_error(body: dict) -> str:
    status = body.get('status')
    if status in {401, 403}:
        return f'HTTP {status} · проверьте права API-токена на эту операцию'
    if status == 404:
        return 'HTTP 404 · проверьте поддержку операции в этой версии панели и доступ API'
    if body.get('raw'):
        return f'Панель вернула неожиданный ответ (HTTP {status})'
    return str(body.get('msg') or 'Панель отклонила запрос. Проверьте доступ к релизам и журнал панели')[:240]


def _xui_msg(body: dict[str, Any], fallback: str) -> str:
    msg = str(body.get('msg') or '').strip()
    status = body.get('status')
    if body.get('raw') and status:
        extra = f'HTTP {status}'
        return f'{msg} ({extra})' if msg else extra
    return msg or fallback


def email_from_client_row(row: dict[str, Any]) -> str:
    inner = row.get('client') if isinstance(row.get('client'), dict) else row
    if isinstance(inner, dict):
        return str(inner.get('email') or '')
    return ''


def _as_json(response: httpx.Response) -> dict[str, Any]:
    try:
        data = response.json()
    except Exception:
        return {
            'success': False,
            'msg': (response.text or '')[:300],
            'raw': True,
            'status': response.status_code,
        }
    if response.is_error:
        payload = data if isinstance(data, dict) else {}
        return {**payload, 'success': False, 'status': response.status_code}
    return data if isinstance(data, dict) else {'success': False, 'msg': str(data)}


def as_obj(value: Any) -> Any:
    if isinstance(value, str) and value:
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value
