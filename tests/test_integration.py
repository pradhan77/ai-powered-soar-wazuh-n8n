#!/usr/bin/env python3
"""Check the portable Wazuh webhook integration without network access."""
import importlib.machinery
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

path = Path(__file__).resolve().parents[1] / 'integrations' / 'custom-n8n'
loader = importlib.machinery.SourceFileLoader('custom_n8n', str(path))
spec = importlib.util.spec_from_loader(loader.name, loader)
integration = importlib.util.module_from_spec(spec)
loader.exec_module(integration)


class IntegrationTests(unittest.TestCase):
    def test_authenticated_json_request(self):
        alert = {'rule': {'id': '5763'}, 'agent': {'id': '001'}}
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8') as file:
            json.dump(alert, file)
            file.flush()
            with patch.object(integration.sys, 'argv', ['custom-n8n', file.name, 'test-token',
                                                         'http://example.invalid/webhook/wazuh-alert']), \
                    patch.object(integration.urllib.request, 'urlopen', return_value=MagicMock()) as request:
                self.assertEqual(integration.main(), 0)
                req = request.call_args.args[0]
                self.assertEqual(req.get_method(), 'POST')
                self.assertEqual(req.get_header('X-wazuh-token'), 'test-token')
                self.assertEqual(json.loads(req.data), alert)

    def test_missing_token(self):
        with patch.object(integration.sys, 'argv', ['custom-n8n', 'unused', '', 'http://example.invalid']), \
                patch.object(integration.urllib.request, 'urlopen') as request, \
                patch('builtins.print'):
            self.assertEqual(integration.main(), 1)
            request.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
