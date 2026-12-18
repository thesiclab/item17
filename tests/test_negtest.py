"""A live nft table must drop non-gate connections to the gateway port."""
import copy
import unittest

from install import negtest_rules

GATE = ("pipe-gate", 463)
AGW = ("pipe-agw", 464)
PORT = 16100


def table():
    return {"nftables": [
        {"chain": {"name": "output", "hook": "output", "type": "filter"}},
        {"rule": {"chain": "output", "handle": 30, "expr": [
            {"match": {"left": {"meta": {"key": "oifname"}}, "op": "==", "right": "lo"}},
            {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "op": "==", "right": PORT}},
            {"match": {"left": {"meta": {"key": "skuid"}}, "op": "!=", "right": GATE[1]}},
            {"counter": {"packets": 0, "bytes": 0}}, {"drop": None},
        ]}},
    ]}


class NegativeGatewayTest(unittest.TestCase):
    def reject(self, doc, reason):
        findings = negtest_rules.check(doc, GATE, PORT)
        self.assertTrue(any(reason in finding for finding in findings), findings)

    def test_accepts_the_gate_only_rule_in_the_hooked_output_chain(self):
        self.assertEqual(negtest_rules.check(table(), GATE, PORT), [])

    def test_exempting_the_wrong_process_does_not_protect_the_port(self):
        doc = table()
        doc["nftables"][1]["rule"]["expr"][2]["match"]["right"] = AGW[1]
        self.reject(doc, "gate-only drop rule")

    def test_drop_in_an_unhooked_chain_does_not_protect_port(self):
        doc = table()
        doc["nftables"][1]["rule"]["chain"] = "unused"
        self.reject(doc, "gate-only drop rule")

    def test_additional_policy_in_output_is_not_silently_accepted(self):
        doc = table()
        accept = copy.deepcopy(doc["nftables"][1])
        accept["rule"]["expr"] = [{"accept": None}]
        doc["nftables"].insert(1, accept)
        self.reject(doc, "unexpected rule")
