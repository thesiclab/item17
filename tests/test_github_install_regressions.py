"""Benign offline installer and firewall lifecycle invariants; no host commands run."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from common import config
from install import github_nft, render
from tests import GENERIC_SITE
from tests.test_cli import Base


class FirewallLifecycle(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, ITEM17_SITE=GENERIC_SITE))

    def test_host_reload_quiesces_before_any_load_and_keeps_inactive_stopped(self):
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 3 if argv[1] == 'is-active' and
                                                argv[-1] != 'i17-gate.service' else 0)

        with patch.object(github_nft.subprocess, 'run', side_effect=run):
            reload_host = getattr(github_nft, 'reload_host', None)
            self.assertTrue(callable(reload_host), 'host reload needs a pre-flush listener barrier')
            reload_host(lambda: calls.append(['github-load']) or 0)
        stop = next(i for i, c in enumerate(calls) if c[:2] == ['/usr/bin/systemctl', 'stop'])
        host = calls.index(['/usr/sbin/nft', '-f', '/etc/nftables.conf'])
        self.assertLess(stop, host)
        self.assertEqual(calls[-1], ['/usr/bin/systemctl', '--no-block', 'start', 'i17-gate.service'])

    def test_reload_failure_never_starts_listeners(self):
        for fail_at in ('stop', '/etc/nftables.conf', 'gateway', 'github'):
            with self.subTest(fail_at=fail_at):
                calls = []

                def run(argv, **kw):
                    calls.append(argv)
                    failed = (argv[1] == fail_at or argv[-1] == fail_at or
                              fail_at == 'gateway' and argv[-1].endswith('_agw.nft'))
                    return subprocess.CompletedProcess(argv, 1 if failed else 0)

                with patch.object(github_nft.subprocess, 'run', side_effect=run):
                    reload_host = getattr(github_nft, 'reload_host', None)
                    self.assertTrue(callable(reload_host), 'host reload needs a pre-flush listener barrier')
                    self.assertNotEqual(reload_host(lambda: 1 if fail_at == 'github' else 0), 0)
                self.assertFalse(any('start' in c for c in calls))

    def test_host_unit_uses_guarded_reload_not_post_flush_propagation(self):
        files = render.render(config.load(GENERIC_SITE))
        installed = {render.installed_path(name, config.load(GENERIC_SITE)): text for name, text in files.items()}
        host = installed.get('/etc/systemd/system/nftables.service.d/50-i17.conf', '')
        self.assertIn('reload-host', host)
        self.assertNotIn('ReloadPropagatedFrom=', files['install/units/i17-nft.service'])
        socket = files['install/units/i17-adapt.socket']
        self.assertIn('BindsTo=i17-nft.service', socket)
        self.assertIn('After=i17-nft.service', socket)


class TrustedRules(unittest.TestCase):
    def test_only_trusted_regular_rules_and_directory_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / 'github'
            folder.mkdir()
            rules = folder / 'git.nft'
            rules.write_text('# benign fixture\n')
            read = getattr(github_nft, 'read_trusted', None)
            self.assertTrue(callable(read), 'root nft input must have a trusted descriptor chain')
            self.assertEqual(read('/github/git.nft', root=tmp, owner=os.geteuid()), '# benign fixture\n')
            for target in (root, folder, rules):
                for mode in (0o775, 0o777):
                    with self.subTest(target=target.name, mode=mode):
                        old = target.stat().st_mode & 0o777
                        target.chmod(mode)
                        try:
                            with self.assertRaises((OSError, ValueError)):
                                read('/github/git.nft', root=tmp, owner=os.geteuid())
                        finally:
                            target.chmod(old)
            with self.assertRaises(ValueError):
                read('/github/git.nft', root=tmp, owner=os.geteuid() + 1)
            # Model a different owner on each descriptor without needing chown.
            fstat = os.fstat
            for component in (root, folder, rules):
                inode = component.stat().st_ino

                def changed_owner(fd):
                    st = fstat(fd)
                    if st.st_ino != inode:
                        return st
                    from types import SimpleNamespace
                    return SimpleNamespace(st_uid=os.geteuid() + 1, st_mode=st.st_mode)

                with self.subTest(owner_of=component.name), patch.object(os, 'fstat', side_effect=changed_owner):
                    with self.assertRaises(ValueError):
                        read('/github/git.nft', root=tmp, owner=os.geteuid())
            rules.rename(folder / 'real.nft')
            rules.symlink_to('real.nft')
            with self.assertRaises((OSError, ValueError)):
                read('/github/git.nft', root=tmp, owner=os.geteuid())
            rules.unlink()
            (root / 'alias').symlink_to('github', target_is_directory=True)
            with self.assertRaises((OSError, ValueError)):
                read('/alias/real.nft', root=tmp, owner=os.geteuid())


class InstallerRegressions(Base):
    def setUp(self):
        super().setUp()
        if Path('/usr/bin/busybox').exists():
            awk = Path(self.d) / 'stubs/awk'
            awk.write_text('#!/bin/sh\nexec /usr/bin/busybox awk "$@"\n')
            awk.chmod(0o755)

    def github_site(self):
        site = Path(self.d) / 'site.toml'
        site.write_text(Path(GENERIC_SITE).read_text() + '\n[github]\nidentities = "/etc/i17/github/identities.toml"\n')
        identities = Path(self.p('/etc/i17/github/identities.toml'))
        identities.parent.mkdir(parents=True, exist_ok=True)
        identities.write_text('[users]\noperator = "operator"\n')
        identities.chmod(0o644)
        self.env['ITEM17_SITE'] = str(site)
        return identities

    def test_missing_github_seal_preserves_live_gateway_config(self):
        self.install_core()
        cfg = Path(self.p('/etc/i17/agentgateway/config.yaml'))
        old = cfg.read_bytes()
        self.github_site()
        result = self.sim('install-core', '--agw-bin', self.agw,
                          env=dict(self.env, SIM_NOW='20261128T120500'), ok=False)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('no sealed credential', result.stderr)
        self.assertEqual(cfg.read_bytes(), old)

    def test_disabling_github_removes_only_obsolete_files_and_restores_gate(self):
        self.github_site()
        store = Path(self.p('/etc/credstore.encrypted/i17-agw'))
        store.mkdir(parents=True)
        (store / 'github-classic').write_text('fixture seal')
        self.install_core()
        keep = Path(self.p('/etc/i17/github/operator-note'))
        keep.write_text('operator data')
        (store / 'github-classic').unlink()
        self.env['ITEM17_SITE'] = GENERIC_SITE
        result = self.install_core(SIM_NOW='20261128T120500')
        for name in ('/etc/systemd/system/i17-gate.service.d/50-github.conf',
                     '/etc/systemd/system/i17-agw.service.d/05-github.conf',
                     '/etc/systemd/system/i17-github-nft.service', '/etc/i17/github/git.nft',
                     '/etc/i17/github/gh/config.yml'):
            self.assertFalse(Path(self.p(name)).exists(), name)
        self.assertEqual(keep.read_text(), 'operator data')
        self.assertIn('systemctl stop i17-gate.service', result.stdout)
        self.assertIn('systemctl stop i17-github-nft.service', result.stdout)
        self.assertIn('systemctl restart i17-mint.service i17-gate.service i17-agw.service', result.stdout)

    def test_existing_github_directory_is_repaired_before_writing_rules(self):
        identities = self.github_site()
        identities.parent.chmod(0o777)
        store = Path(self.p('/etc/credstore.encrypted/i17-agw'))
        store.mkdir(parents=True)
        (store / 'github-classic').write_text('fixture seal')
        self.install_core()
        self.assertEqual(identities.parent.stat().st_mode & 0o777, 0o755)
        self.assertEqual(Path(self.p('/etc/i17/github/git.nft')).stat().st_mode & 0o022, 0)

    def test_symlinked_github_rule_destination_is_rejected(self):
        self.github_site()
        target = Path(self.p('/etc/i17/operator-note'))
        target.write_text('operator data')
        rules = Path(self.p('/etc/i17/github/git.nft'))
        rules.symlink_to(target)
        result = self.sim('install-core', '--agw-bin', self.agw, ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('symlink', result.stderr)
        self.assertEqual(target.read_text(), 'operator data')


if __name__ == '__main__':
    unittest.main()
