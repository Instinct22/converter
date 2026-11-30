from copy import deepcopy
import json

import pytest

from app import adblock
from app.xui import XuiError


class Panel:
    def __init__(self):
        self.api = {'inboundTag': ['api'], 'outboundTag': 'api'}
        self.custom = {'port': '443', 'outboundTag': 'direct'}
        self.config = {
            'routing': {'rules': [self.api, self.custom]},
            'outbounds': [{'tag': 'deny', 'protocol': 'blackhole'}],
            'log': {'loglevel': 'warning'},
        }
        self.route_ok = True
        self.saves = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def call(self, path, fields, form=False):
        if path.endswith('/update'):
            assert form and fields['outboundTestUrl'] == 'https://example.org/test'
            self.config = json.loads(fields['xraySetting'])
            self.saves += 1
        elif path.endswith('/routeTest'):
            return {'success': True, 'obj': {'matched': self.route_ok, 'outboundTag': 'deny'}}
        else:
            assert path == '/panel/api/xray/'
            return {'success': True, 'obj': json.dumps({
                'xraySetting': self.config, 'outboundTestUrl': 'https://example.org/test'})}
        return {'success': True}


def test_apply_preserves_rules_and_repeated_apply_is_read_only(monkeypatch):
    panel = Panel()
    scoped = {'type': 'field', 'domain': [adblock.ADS], 'inboundTag': ['one'], 'outboundTag': 'deny'}
    panel.config['routing']['rules'].append(scoped)
    monkeypatch.setattr(adblock, 'XuiClient', lambda node: panel)
    assert not adblock.adblock_status(panel)
    adblock.apply_adblock(None)
    adblock.apply_adblock(None)
    assert panel.saves == 1
    api, ads, custom, kept = panel.config['routing']['rules']
    assert (api, custom, kept) == (panel.api, panel.custom, scoped)
    assert ads == {'type': 'field', 'domain': [adblock.ADS], 'outboundTag': 'deny'}
    assert adblock.adblock_status(panel)


def test_unconfirmed_route_restores_original_template(monkeypatch):
    panel = Panel()
    original = deepcopy(panel.config)
    panel.route_ok = False
    monkeypatch.setattr(adblock, 'XuiClient', lambda node: panel)
    monkeypatch.setattr(adblock.time, 'sleep', lambda seconds: None)
    with pytest.raises(XuiError, match='не подтвердил'):
        adblock.apply_adblock(None)
    assert panel.config == original
    assert panel.saves == 2
