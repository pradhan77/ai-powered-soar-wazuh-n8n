#!/usr/bin/env python3
"""Unit checks for the active response; does not modify the firewall."""
import importlib.machinery
import importlib.util
import unittest
from unittest.mock import patch, Mock
from pathlib import Path

path = Path(__file__).resolve().parents[1] / 'active-response' / 'soar-firewall-drop'
loader = importlib.machinery.SourceFileLoader('soar_firewall_drop', str(path))
spec = importlib.util.spec_from_loader(loader.name, loader)
response = importlib.util.module_from_spec(spec)
loader.exec_module(response)


class TimedResponseTests(unittest.TestCase):
    def test_valid_sources(self):
        self.assertEqual(response.eligible_source('192.168.1.200'), '192.168.1.200')
        self.assertEqual(response.eligible_source('203.0.113.5'), '203.0.113.5')
        self.assertEqual(response.eligible_source('2001:db8::5'), '2001:db8::5')
        self.assertEqual(response.eligible_source('fd00::10'), 'fd00::10')

    def test_protected_and_malformed_sources(self):
        for ip in ('127.0.0.2', '100.64.1.1', '100.127.255.255', '169.254.0.1',
                   '0.0.0.0', '224.0.0.1', '255.255.255.255', '999.1.1.1', '::1',
                   '203.0.113.5; flush ruleset', '::', '::ffff:c000:201', '::ffff:192.0.2.1',
                   'fe80::1', 'fe80::1%wlan0', 'ff02::1', 'fd7a:115c:a1e0::1', '::abcd'):
            with self.subTest(ip=ip):
                with self.assertRaises(ValueError):
                    response.eligible_source(ip)

    def test_upgrade_preserves_ipv4_set(self):
        def fake_nft(*args, **kwargs):
            return Mock(returncode=1 if args == ('list', 'set', 'inet', response.TABLE, response.SETS[6]) else 0)
        with patch.object(response, 'nft', side_effect=fake_nft) as command:
            response.ensure_table()
        migration = command.call_args.kwargs['input_text']
        self.assertIn('type ipv6_addr', migration)
        self.assertIn('ip6 saddr @blocked_v6 drop', migration)
        self.assertNotIn('flush', migration)
        self.assertNotIn('delete', migration)

    def test_timeout(self):
        self.assertEqual(response.TIMEOUT, '10m')


if __name__ == '__main__':
    unittest.main(verbosity=2)
