"""Manage the fleet's domain-based ad filter through the 3x-ui API."""
from copy import deepcopy
import json
from threading import Lock
import time

from app.xui import XuiClient, XuiError, as_obj

ADS = 'geosite:category-ads-all'
_apply_lock = Lock()


def _template(xui):
    response = xui.call('/panel/api/xray/', {})
    settings = as_obj(response.get('obj'))
    if response.get('success') and isinstance(settings, dict):
        config = as_obj(settings.get('xraySetting'))
        if (isinstance(settings.get('outboundTestUrl'), str)
                and isinstance(config, dict) and isinstance(config.get('outbounds'), list)
                and isinstance(config.get('routing'), dict)
                and isinstance(config['routing'].get('rules'), list)
                and all(isinstance(row, dict) for row in config['outbounds'] + config['routing']['rules'])):
            return config, settings['outboundTestUrl']
    raise XuiError('Не удалось прочитать шаблон Xray')


def _block_tags(config):
    return [ob['tag'] for ob in config['outbounds'] if ob.get('protocol') == 'blackhole' and ob.get('tag')]


def _matches(rule, tags):
    return (rule.get('type', 'field') == 'field' and rule.get('enabled', True)
            and rule.get('outboundTag') in tags and isinstance(rule.get('domain'), list)
            and ADS in rule['domain']
            and not rule.keys() - {'type', 'domain', 'outboundTag', 'ruleTag', 'enabled'})


def _prepare(config):
    tags = _block_tags(config)
    if not tags:
        raise XuiError('В шаблоне Xray отсутствует выход blackhole с тегом')
    rules = config['routing']['rules']
    index = next((i for i, r in enumerate(rules) if r.get('inboundTag') != ['api']), len(rules))
    existing = next((i for i, r in enumerate(rules) if _matches(r, tags)), None)
    if existing == index:
        return
    rule = {'type': 'field', 'domain': [ADS], 'outboundTag': tags[0]}
    if existing is not None and rules[existing].get('domain') == [ADS]:
        rule = rules.pop(existing)
    rules.insert(index, rule)


def _route_blocked(xui, config):
    tags = _block_tags(config)
    if not any(_matches(rule, tags) for rule in config['routing']['rules']):
        return False
    response = xui.call('/panel/api/xray/routeTest',
                        {'domain': 'doubleclick.net', 'port': '443', 'network': 'tcp'}, form=True)
    result = response.get('obj')
    if not response.get('success') or not isinstance(result, dict) or 'matched' not in result:
        raise XuiError('Не удалось проверить маршрут в Xray')
    return result['matched'] is True and result.get('outboundTag') in tags


def adblock_status(xui):
    config, _ = _template(xui)
    return _route_blocked(xui, config)


def _save(xui, config, test_url):
    fields = {'xraySetting': json.dumps(config), 'outboundTestUrl': test_url}
    result = xui.call('/panel/api/xray/update', fields, form=True)
    if not result.get('success'):
        raise XuiError('3x-ui не подтвердил сохранение шаблона Xray')


def apply_adblock(node):
    with _apply_lock, XuiClient(node) as xui:
        original, test_url = _template(xui)
        config = deepcopy(original)
        _prepare(config)
        if config == original and _route_blocked(xui, config):
            return
        if _template(xui) != (original, test_url):
            raise XuiError('Шаблон Xray изменился во время проверки')
        try:
            _save(xui, config, test_url)
            for attempt in range(4):
                if attempt:
                    time.sleep(1)
                try:
                    if adblock_status(xui):
                        return
                except XuiError:
                    if attempt == 3:
                        raise
            raise XuiError('Xray не подтвердил блокировку рекламного домена')
        except XuiError:
            # A failed update can already have persisted the template.
            # Use a fresh connection after transport errors and respect later edits.
            if original != config:
                with XuiClient(node) as recovery:
                    if _template(recovery) == (config, test_url):
                        _save(recovery, original, test_url)
            raise
