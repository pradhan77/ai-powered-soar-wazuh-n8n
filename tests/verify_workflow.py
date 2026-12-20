#!/usr/bin/env python3
"""Read-only regression checks for the published n8n SOAR workflow."""
import json
import sqlite3
import subprocess
import unittest
from pathlib import Path
from contextlib import closing

DATABASE = Path(__file__).resolve().parents[1] / 'n8n_data' / 'database.sqlite'


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with closing(sqlite3.connect(f'{DATABASE.as_uri()}?mode=ro', uri=True)) as conn:
            row = conn.execute('''SELECT nodes, connections, active, versionId,
                                  activeVersionId FROM workflow_entity
                                  WHERE name = ?''', ('My workflow',)).fetchone()
            cls.published_runtime = conn.execute('SELECT publishedVersionId FROM workflow_published_version').fetchone()[0]
        cls.nodes = {node['name']: node for node in json.loads(row[0])}
        cls.connections = json.loads(row[1])
        cls.active, cls.version, cls.published = row[2:]

    def test_published(self):
        self.assertEqual(self.active, 1)
        self.assertEqual(self.version, self.published)
        self.assertEqual(self.published, self.published_runtime)
        self.assertIn('!soar-firewall-drop', self.nodes['Wazuh Block']['parameters']['jsonBody'])

    def test_fallback_routes_and_fields(self):
        for name in ('Message a model', 'PARSE IT'):
            self.assertEqual(self.nodes[name]['onError'], 'continueErrorOutput')
            self.assertEqual(self.connections[name]['main'][1][0]['node'], 'Fallback')
        self.assertEqual(self.connections['Fallback']['main'][0][0]['node'], 'If1')
        self.assertEqual(self.connections['PARSE IT']['main'][0][0]['node'], 'Analysis Valid')
        self.assertEqual(self.connections['Analysis Valid']['main'][1][0]['node'], 'Fallback')
        fields = {item['name'] for item in self.nodes['Fallback']['parameters']['assignments']['assignments']}
        self.assertEqual(fields, {'severity', 'likely_cause', 'recommended_action', 'source_ip',
                                  'agent_name', 'rule_description', 'rule_level'})
        for name in ('Wazuh Block', 'Send a message1'):
            self.assertNotIn("$('PARSE IT')", json.dumps(self.nodes[name]['parameters']))

    def evaluate(self, name, event):
        expression = self.nodes[name]['parameters']['conditions']['conditions'][0]['leftValue']
        self.assertTrue(expression.startswith('={{') and expression.endswith('}}'))
        script = '''const event = JSON.parse(process.argv[1]);
const $ = () => ({ item: { json: event } });
const $json = event;
process.stdout.write(JSON.stringify(Boolean(''' + expression[3:-2] + ')));'
        result = subprocess.run(['node', '-e', script, json.dumps(event)], check=True,
                                text=True, capture_output=True)
        return json.loads(result.stdout)

    def test_webhook_status_and_response_failure(self):
        self.assertEqual(self.nodes['Webhook']['parameters']['responseMode'], 'responseNode')
        self.assertEqual(self.nodes['Accept Alert']['parameters']['options']['responseCode'], 202)
        self.assertEqual(self.nodes['Reject Unauthorized']['parameters']['options']['responseCode'], 401)
        self.assertEqual(self.connections['If']['main'][0][0]['node'], 'Accept Alert')
        self.assertEqual(self.connections['If']['main'][1][0]['node'], 'Reject Unauthorized')
        for name in ('Wazuh Auth', 'Wazuh Block', 'Block OK'):
            self.assertEqual(self.connections[name]['main'][1][0]['node'], 'Response Failure Notification')
        for name in ('Wazuh Auth', 'Wazuh Block'):
            self.assertTrue(self.nodes[name]['retryOnFail'])
            self.assertEqual(self.nodes[name]['maxTries'], 3)
            self.assertFalse(self.nodes[name]['parameters']['options'].get('allowUnauthorizedCerts', False))

    def test_analysis_validation(self):
        self.assertTrue(self.evaluate('Analysis Valid', {'severity': 'high', 'likely_cause': 'SSH failures', 'recommended_action': 'Review logs'}))
        self.assertFalse(self.evaluate('Analysis Valid', {'severity': None, 'likely_cause': None, 'recommended_action': None}))
        self.assertFalse(self.evaluate('Analysis Valid', {'severity': 'high', 'likely_cause': '', 'recommended_action': 'Review logs'}))

    def test_rule_policy(self):
        for rule_id, level, expected in [('5712', 10, True), ('5763', 10, True),
                                         ('5760', 5, False), ('5712', 5, False),
                                         ('9999', 15, False)]:
            with self.subTest(rule=rule_id, level=level):
                self.assertEqual(self.evaluate('If1', {'rule_id': rule_id, 'rule_level': level}), expected)

    def test_block_safety(self):
        for addr, expected in [('192.168.1.200', True), ('203.0.113.5', True),
                               ('100.64.0.1', False), ('100.127.255.255', False),
                               ('127.0.0.2', False), ('0.0.0.0', False),
                               ('169.254.1.1', False), ('224.0.0.1', False),
                               ('255.255.255.255', False), ('999.0.0.1', False),
                               ('::1', False), ('2001:db8::1', True), ('fd00::10', True),
                               ('fd7a:115c:a1e0::1', False), ('::ffff:c000:201', False),
                               ('::ffff:192.0.2.1', False), ('fe80::1', False),
                               ('ff02::1', False), ('::', False), ('2001:db8:::1', False), ('', False)]:
            with self.subTest(address=addr):
                self.assertEqual(self.evaluate('Valid IP', {'agent_id': '001', 'source_ip': addr}), expected)
        self.assertFalse(self.evaluate('Valid IP', {'agent_id': '002', 'source_ip': '203.0.113.5'}))


if __name__ == '__main__':
    unittest.main(verbosity=2)
