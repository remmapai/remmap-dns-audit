"""Comprehensive positive and negative unit tests for remmap-dns-audit."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from remmap_dns_audit.cli import main
from remmap_dns_audit.engine import audit_paths, audit_text, fetch_live_doh_records, save_baseline
from remmap_dns_audit.mcp_server import handle_request
from remmap_dns_audit.report import format_asff, format_json, format_markdown, format_sarif, format_text
from remmap_dns_audit.rules import RULES_LIST

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestDnsAuditRules(unittest.TestCase):
    def test_rule_catalog_has_24_unique_rules(self) -> None:
        self.assertEqual(len(RULES_LIST), 24)
        ids = [r.id for r in RULES_LIST]
        self.assertEqual(len(set(ids)), 24)
        self.assertEqual(ids[0], "DNS001")
        self.assertEqual(ids[-1], "DNS024")

    def test_hardened_examples_have_zero_findings(self) -> None:
        for rel in (
            "zone/hardened.zone",
            "bind/hardened.named.conf",
            "terraform/hardened.tf",
            "json/hardened.json",
        ):
            res = audit_paths([str(EXAMPLES / rel)])
            self.assertEqual(res["files_scanned"], 1, rel)
            self.assertEqual(res["findings"], [], f"Expected 0 findings for {rel}, got: {res['findings']}")

    def test_vulnerable_zone_triggers_expected_rules(self) -> None:
        res = audit_paths([str(EXAMPLES / "zone/vulnerable.zone")])
        ids = {f.rule_id for f in res["findings"]}
        expected = {
            "DNS002", "DNS003", "DNS004", "DNS005", "DNS007", "DNS008",
            "DNS009", "DNS010", "DNS012", "DNS013", "DNS014", "DNS015",
            "DNS016", "DNS017", "DNS021", "DNS022", "DNS023", "DNS024",
        }
        self.assertTrue(expected.issubset(ids), f"Missing rules: {expected - ids}")

    def test_vulnerable_bind_conf_triggers_bind_rules(self) -> None:
        res = audit_paths([str(EXAMPLES / "bind/vulnerable.named.conf")])
        ids = {f.rule_id for f in res["findings"]}
        self.assertEqual(ids, {"DNS018", "DNS019", "DNS020"})

    def test_missing_spf_dmarc_caa_and_issuewild(self) -> None:
        zone_no_auth = """
$ORIGIN bare.example.
$TTL 300
@ IN NS ns1.bare.example.
@ IN NS ns2.bare.example.
@ IN A 198.51.100.1
"""
        ids = {f.rule_id for f in audit_text(zone_no_auth, "bare.zone")}
        self.assertEqual(ids, {"DNS001", "DNS006", "DNS010"})

        zone_caa_no_wild = """
$ORIGIN caa.example.
$TTL 300
@ IN NS ns1.caa.example.
@ IN NS ns2.caa.example.
@ IN A 198.51.100.1
@ IN TXT "v=spf1 -all"
_dmarc IN TXT "v=DMARC1; p=reject; rua=mailto:d@caa.example"
@ IN CAA 0 issue "letsencrypt.org"
"""
        ids2 = {f.rule_id for f in audit_text(zone_caa_no_wild, "caa.zone")}
        self.assertEqual(ids2, {"DNS011"})

    def test_private_ip_variants_including_tailscale_cgnat(self) -> None:
        zone = """
$ORIGIN leak.example.
$TTL 300
@ IN NS ns1.leak.example.
@ IN NS ns2.leak.example.
@ IN TXT "v=spf1 -all"
_dmarc IN TXT "v=DMARC1; p=reject; rua=mailto:d@leak.example"
@ IN CAA 0 issue "letsencrypt.org"
@ IN CAA 0 issuewild ";"
a IN A 100.64.10.5
b IN A 192.168.1.10
c IN A 172.16.5.4
d IN A 127.0.0.1
e IN AAAA fd00::1
"""
        findings = [f for f in audit_text(zone, "leak.zone") if f.rule_id == "DNS022"]
        self.assertEqual(len(findings), 5)

    def test_excessive_ttl_on_a_record_but_allowed_on_ns(self) -> None:
        zone = """
$ORIGIN ttl.example.
$TTL 300
@ 1209600 IN NS ns1.ttl.example.
@ 1209600 IN NS ns2.ttl.example.
@ 1209600 IN A 198.51.100.1
@ IN TXT "v=spf1 -all"
_dmarc IN TXT "v=DMARC1; p=reject; rua=mailto:d@ttl.example"
@ IN CAA 0 issue "letsencrypt.org"
@ IN CAA 0 issuewild ";"
"""
        findings = [f for f in audit_text(zone, "ttl.zone") if f.rule_id == "DNS021"]
        self.assertEqual(len(findings), 1)

    def test_inline_ignore_and_baseline(self) -> None:
        zone = """
$ORIGIN ign.example.
$TTL 300
@ IN NS ns1.ign.example.
@ IN NS ns2.ign.example.
@ IN A 198.51.100.1
@ IN TXT "v=spf1 -all"
_dmarc IN TXT "v=DMARC1; p=reject; rua=mailto:d@ign.example"
@ IN CAA 0 issue "letsencrypt.org"
@ IN CAA 0 issuewild ";"
; remmap-dns-audit: ignore DNS016
docs IN CNAME myorg.github.io.
"""
        self.assertEqual(audit_text(zone, "ign.zone"), [])

        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "v.zone"
            bpath = Path(td) / "baseline.json"
            zpath.write_text((EXAMPLES / "zone/vulnerable.zone").read_text(encoding="utf-8"), encoding="utf-8")
            res1 = audit_paths([str(zpath)])
            self.assertGreater(len(res1["findings"]), 0)
            save_baseline(str(bpath), res1["findings"])
            res2 = audit_paths([str(zpath)], baseline_path=str(bpath))
            self.assertEqual(res2["findings"], [])
            self.assertEqual(res2["suppressed_by_baseline"], len(res1["findings"]))

    def test_terraform_and_json_vulnerable_detection(self) -> None:
        tf = """
resource "cloudflare_record" "takeover" {
  zone_id = "abc"
  name    = "blog.example.com"
  type    = "CNAME"
  value   = "old-blog.netlify.app"
  ttl     = 300
}
"""
        ids = {f.rule_id for f in audit_text(tf, "dns.tf")}
        self.assertIn("DNS016", ids)

        snap = json.dumps({
            "zone": "snap.example",
            "records": [
                {"name": "@", "type": "A", "value": "10.1.2.3", "ttl": 0}
            ]
        })
        ids_json = {f.rule_id for f in audit_text(snap, "snap.json")}
        self.assertTrue({"DNS001", "DNS006", "DNS010", "DNS021", "DNS022"}.issubset(ids_json))

    def test_ssrf_guard_on_live_doh(self) -> None:
        for bad in ("127.0.0.1", "localhost", "http://169.254.169.254", "printer.local", "internal.internal", "bad domain"):
            with self.assertRaises(ValueError):
                fetch_live_doh_records(bad)

    def test_report_formats_sarif_asff_json_markdown_text(self) -> None:
        res = audit_paths([str(EXAMPLES / "zone/vulnerable.zone")])
        self.assertIn("DNS002", format_text(res))
        self.assertIn("DNS002", format_markdown(res))
        j = json.loads(format_json(res))
        self.assertEqual(j["tool"], "remmap-dns-audit")
        sarif = json.loads(format_sarif(res))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)
        asff = json.loads(format_asff(res, aws_account_id="123456789012", aws_region="us-west-2"))
        self.assertGreater(len(asff["Findings"]), 0)
        self.assertEqual(asff["Findings"][0]["SchemaVersion"], "2018-10-08")
        self.assertEqual(asff["Findings"][0]["AwsAccountId"], "123456789012")

    def test_mcp_server_protocol(self) -> None:
        init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "remmap-dns-audit")
        tools = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(tools["result"]["tools"]), 3)
        rules_call = handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_dns_rules", "arguments": {}}})
        parsed_rules = json.loads(rules_call["result"]["content"][0]["text"])
        self.assertEqual(len(parsed_rules), 24)
        content_call = handle_request({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "audit_dns_content", "arguments": {"content": "options { allow-transfer { any; }; };", "filename": "named.conf"}},
        })
        parsed = json.loads(content_call["result"]["content"][0]["text"])
        self.assertTrue(any(f["rule_id"] == "DNS018" for f in parsed["findings"]))

    def test_cli_exit_codes(self) -> None:
        self.assertEqual(main(["list-rules"]), 0)
        self.assertEqual(main(["audit", str(EXAMPLES / "zone/hardened.zone"), "--fail-on", "info"]), 0)
        self.assertEqual(main(["audit", str(EXAMPLES / "zone/vulnerable.zone"), "--fail-on", "error"]), 1)
        self.assertEqual(main(["audit", str(EXAMPLES / "zone/vulnerable.zone"), "--fail-on", "none"]), 0)


if __name__ == "__main__":
    unittest.main()
