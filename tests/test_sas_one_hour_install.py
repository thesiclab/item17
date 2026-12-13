# SPDX-License-Identifier: Apache-2.0
"""Sas Mode's staged units bound the authority without enabling it at boot."""
import configparser
from pathlib import Path
import unittest

from cli import native
from common import config
from install import render

REPO = Path(__file__).resolve().parents[1]


class SasOneHourInstallTests(unittest.TestCase):
    def test_staged_units_order_and_revoke_the_lease(self):
        prefix = 'deskbox'
        site = config.loads(native.site_text(REPO, 'nobody').replace('trailcam', prefix))
        with config.using(site):
            payload = native.build_install(site, REPO, 65534, b'test gateway payload').files

        command_name = f'{prefix}-sas-root'
        command = payload[f'/usr/local/bin/{command_name}']
        self.assertIsNone(render.PLACEHOLDER_RE.search(command))
        self.assertIn(site.fw_lib, command)
        self.assertIn(f'{command_name}: unavailable or refused', command)

        def unit(name):
            text = payload[f'/etc/systemd/system/{name}']
            self.assertIsNone(render.PLACEHOLDER_RE.search(text))
            self.assertNotIn('trailcam', text)
            result = configparser.ConfigParser(interpolation=None)
            result.read_string(text)
            self.assertNotIn('Install', result, f'{name} must not be enabled at boot')
            return result

        sas_name = f'{prefix}-sas.service'
        elevate_name = f'{prefix}-sas-elevate.service'
        timer_name = f'{prefix}-sas-stop.timer'
        stop_name = f'{prefix}-sas-stop.service'
        sas = unit(sas_name)
        self.assertEqual(sas['Service']['Type'], 'notify')
        self.assertEqual(sas['Service']['RuntimeMaxSec'], '1h5min')
        self.assertEqual(sas['Service']['ExecStopPost'], f'+{site.python} -IB {site.fw_lib}/sasmode/service.py teardown')
        self.assertEqual(set(sas['Unit']['Wants'].split()), {elevate_name, timer_name})

        elevate = unit(elevate_name)
        timer = unit(timer_name)
        for dependent in (elevate, timer):
            for dependency in ('After', 'BindsTo', 'PartOf'):
                self.assertIn(sas_name, dependent['Unit'][dependency].split())
        self.assertEqual(elevate['Unit']['OnFailure'], stop_name)
        self.assertEqual(elevate['Service']['Type'], 'notify')
        self.assertEqual(elevate['Service']['KillMode'], 'control-group')
        self.assertEqual(timer['Timer']['OnActiveSec'], '1h')
        self.assertEqual(timer['Timer']['Unit'], stop_name)
        stop = unit(stop_name)
        self.assertEqual(stop['Unit']['Conflicts'], sas_name)
        self.assertEqual(stop['Unit']['After'], sas_name)
