import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from client.credential_status import observation
from client.lease_status import lease_observation


class LeaseObservation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'status.json'

    def read(self, stopped=True, present=None):
        def open_parent(path):
            return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        return lease_observation(self.path, open_parent, lambda: stopped, lambda: present)

    def test_locked_socket_sample_survives_missed_one_second_polls(self):
        sample = observation(self.read)
        self.assertEqual((sample['mode'], sample['seconds_left']), ('locked', None))
        self.assertGreater(sample['valid_for_ms'], 3000)
        self.assertLessEqual(sample['valid_for_ms'], 5000)
        self.assertIsNone(self.read(stopped=False))

    def test_present_record_never_uses_teardown_even_if_validator_rejects_it(self):
        self.path.write_text('expired')
        self.assertIsNone(self.read())
        active = {'mode': 'active', 'seconds_left': 5, 'valid_for_ms': 330}
        self.assertEqual(self.read(stopped=False, present=active), active)

    def test_dangling_link_lookup_failure_and_missing_parent_are_not_absence(self):
        self.path.symlink_to('unavailable')
        self.assertIsNone(self.read())
        with patch('client.lease_status.os.stat', side_effect=PermissionError()):
            self.assertIsNone(self.read())
        self.path = self.path.parent / 'missing' / 'status.json'
        self.assertIsNone(self.read())

    def test_record_reappearing_during_broker_check_is_not_locked(self):
        def stopped():
            self.path.touch()
            return True
        self.assertIsNone(lease_observation(self.path, lambda p: os.open(p, os.O_DIRECTORY), stopped, lambda: None))

    def test_replaced_status_parent_or_reactivating_broker_is_unknown(self):
        parent = self.path.parent / 'records'
        parent.mkdir()
        def swap():
            parent.rename(parent.with_name('old-records'))
            parent.mkdir()
            return True
        opener = lambda p: os.open(p, os.O_DIRECTORY)
        self.assertIsNone(lease_observation(parent / 'status', opener, swap, lambda: None))
        states = iter([True, False])
        self.assertIsNone(lease_observation(parent / 'status', opener, lambda: next(states), lambda: None))
