# SPDX-License-Identifier: Apache-2.0
"""Sas Mode's staged units bound the authority without enabling it at boot."""
import configparser
from pathlib import Path
import unittest

from cli import native
from common import config, paths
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
        self.assertEqual(elevate['Service']['ExecStopPost'], f'{site.python} -IB {site.fw_lib}/sasmode/elevate.py revoke-ssh')
        self.assertFalse(site.v('sas', 'ssh_certificates'))
        for name in ('ssh_lease.py', 'ssh_signer.py'):
            self.assertIn(f'{site.fw_lib}/sasmode/{name}', payload)
        self.assertEqual(timer['Timer']['OnActiveSec'], '1h')
        self.assertEqual(timer['Timer']['Unit'], stop_name)
        stop = unit(stop_name)
        self.assertEqual(stop['Unit']['Conflicts'], sas_name)
        self.assertEqual(stop['Unit']['After'], sas_name)

    def test_provider_assets_are_staged_with_a_prearmed_wake_timer(self):
        base = native.site_text(REPO, 'nobody').replace('trailcam', 'deskbox')
        root_only = config.loads(base)
        root_payload = native.build_install(root_only, REPO, 65534, b'test gateway payload').files
        unitdir = '/etc/systemd/system'
        tmpfiles = '/etc/tmpfiles.d/deskbox-sas.conf'
        for provider, pcrs in (('pass', '7'), ('op', '')):
            with self.subTest(provider=provider):
                text = base + f'''
[vault]
vaults = {{ work = "{provider}:abc123" }}
[sas]
vault_provider = "{provider}"
vaults = ["work"]
provider_sha256 = "{'1' * 64}"
tpm_pcrs = "{pcrs}"
'''
                site = config.loads(text)
                names = paths.table(site)
                payload = native.build_install(site, REPO, 65534, b'test gateway payload', site_config=text).files
                lease = names['SAS_UNIT']
                sweep = names['SAS_SWEEP_UNIT']
                timer = f'{site.prefix}-sas-stop.timer'
                self.assertNotIn(tmpfiles, root_payload)
                self.assertNotIn(f'{unitdir}/{sweep}', root_payload)

                def unit(name):
                    out = configparser.ConfigParser(interpolation=None, strict=False)
                    data = payload[f'{unitdir}/{name}']
                    self.assertNotRegex(data, render.PLACEHOLDER_RE)
                    out.read_string(data)
                    self.assertNotIn('Install', out)
                    return out

                sas = unit(lease)
                self.assertIn(timer, sas['Unit']['After'].split())
                self.assertIn(timer, sas['Unit']['BindsTo'].split())
                self.assertEqual(sas['Service']['RuntimeDirectoryMode'], '0755')
                self.assertIn(Path(names['SAS_READ_SOCKET']).parent.name, sas['Service']['RuntimeDirectory'].split())
                mount, opts = sas['Service']['TemporaryFileSystem'].split(':')
                self.assertEqual(mount, f"{names['SAS_RUN_DIR']}/provider")
                self.assertTrue({'noswap', 'noexec', 'nodev', 'nosuid', 'mode=0700'} <= set(opts.split(',')))
                self.assertEqual(sas['Service']['MemorySwapMax'], '0')
                self.assertEqual(sas['Service']['ProtectControlGroups'], 'yes')
                self.assertEqual(sas['Service']['KillMode'], 'control-group')
                self.assertEqual(sas['Service']['LimitCORE'], '0')
                self.assertEqual(sas['Service']['PrivateDevices'], 'no' if pcrs else 'yes')
                timer_conf = unit(timer)
                self.assertNotIn('After', timer_conf['Unit'])
                self.assertEqual(timer_conf['Unit']['PartOf'], lease)
                self.assertEqual(timer_conf['Timer']['WakeSystem'], 'yes')
                self.assertEqual(timer_conf['Timer']['OnActiveSec'], '1h')
                sweep_conf = unit(sweep)
                self.assertEqual(sweep_conf['Unit']['After'], lease)
                self.assertEqual(sweep_conf['Service']['Type'], 'oneshot')
                self.assertIn('CAP_CHOWN', sweep_conf['Service']['CapabilityBoundingSet'].split())
                directories = payload[tmpfiles]
                self.assertIn(f"d {names['SAS_SWEEP_DIR']} 0700 root root -", directories)
                self.assertIn(f"d {Path(names['SAS_SWEEP_REPORT']).parent} 0755 root root -", directories)
                self.assertIn(f"z {names['SAS_SWEEP_REPORT']} 0600 {site.operator} root -", directories)
                self.assertIn(f"d {names['SAS_AUDIT_DIR']} 0700 root root -", directories)
                self.assertNotIn(mount, directories)
                for rel in ('tools/item17', 'cli/main.py', 'sasmode/providers/__init__.py',
                            f"sasmode/providers/{provider}_cli.py"):
                    self.assertIn(f'{site.fw_lib}/{rel}', payload)
