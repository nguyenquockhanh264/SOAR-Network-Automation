"""Use synthetic switch output and receipts without network access."""
import unittest

from automation.soar_actuator import evaluate_local_policy, verify_port_vlan
from wazuh.relay_receipt import accepted_receipt


CONFIG = """interface Ethernet0/1
 switchport mode access
 switchport access vlan 999"""
STATUS = """Name: Et0/1
Switchport: Enabled
Administrative Mode: static access
Operational Mode: static access
Access Mode VLAN: 999 (QUARANTINE)"""


class PortTests(unittest.TestCase):
    def verified(self, status):
        return verify_port_vlan(CONFIG, status, 999, 'Ethernet0/1')[0]

    def test_matching_outputs(self):
        self.assertTrue(self.verified(STATUS))

    def test_conflicting_vlan(self):
        self.assertFalse(self.verified(STATUS.replace('999', '20')))

    def test_other_port(self):
        self.assertFalse(self.verified(STATUS.replace('Et0/1', 'Et0/2')))

    def test_missing_status(self):
        self.assertFalse(self.verified(''))

    def test_trunk(self):
        self.assertFalse(self.verified(STATUS.replace('static access', 'trunk')))

    def test_protected_uplink(self):
        self.assertFalse(evaluate_local_policy('SW-Access-2', 'Et0/0')[0])


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.body = dict(alert_id='sample', event_id=1, receipt='STORED')

    def test_stored_connection(self):
        self.assertTrue(accepted_receipt('100002', 'sample', 200, self.body))

    def test_other_alert(self):
        self.assertFalse(accepted_receipt('100002', 'other', 200, self.body))

    def test_http_success_alone(self):
        self.assertFalse(accepted_receipt('5760', 'sample', 200, {}))

    def test_unverified_action(self):
        self.body.update(incident_id=1, receipt='APPLIED_VERIFIED',
                         actuator_status='APPLIED_VERIFIED', claim_action_id=1,
                         verified=False)
        self.assertFalse(accepted_receipt('5760', 'sample', 200, self.body))
