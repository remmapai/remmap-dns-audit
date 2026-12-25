"""Deterministic DNS, DNSSEC, email-auth, and BIND security rules (DNS001-DNS024)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

SEVERITY_ORDER: Dict[str, int] = {"info": 1, "warning": 2, "error": 3}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str  # "error" | "warning" | "info"
    category: str  # "email" | "caa" | "dnssec" | "takeover" | "zone" | "bind" | "ttl" | "privacy" | "hygiene"
    cwe: str
    description: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    message: str
    evidence: str = ""
    remediation: str = ""
    fingerprint: str = field(default="")


RULES_LIST: List[Rule] = [
    Rule(
        id="DNS001",
        title="Missing SPF record at zone apex",
        severity="error",
        category="email",
        cwe="CWE-290",
        description="Zone apex has mail or host records without an SPF (v=spf1) TXT record, allowing domain spoofing.",
        remediation="Publish a TXT record at the zone apex such as 'v=spf1 -all' (if no mail is sent) or list authorized senders ending in '-all'.",
    ),
    Rule(
        id="DNS002",
        title="Permissive SPF +all qualifier",
        severity="error",
        category="email",
        cwe="CWE-284",
        description="SPF record ends with '+all', authorizing any IP address on the Internet to send mail as the domain.",
        remediation="Replace '+all' with '-all' (hard fail) or '~all' (soft fail during rollout).",
    ),
    Rule(
        id="DNS003",
        title="Weak or incomplete SPF policy (?all or missing all)",
        severity="warning",
        category="email",
        cwe="CWE-290",
        description="SPF record uses neutral '?all' or omits a terminal 'all' / 'redirect=' mechanism.",
        remediation="Terminate the SPF record with '-all' (preferred) or '~all' after listing authorized senders.",
    ),
    Rule(
        id="DNS004",
        title="Duplicate SPF TXT records on the same owner name",
        severity="error",
        category="email",
        cwe="CWE-436",
        description="Multiple TXT records beginning with 'v=spf1' exist for the same owner name, causing RFC 7208 PermError.",
        remediation="Merge all SPF mechanisms into a single 'v=spf1 ...' TXT record for that owner name.",
    ),
    Rule(
        id="DNS005",
        title="SPF DNS lookup limit exceeded (>10) or deprecated ptr mechanism",
        severity="warning",
        category="email",
        cwe="CWE-400",
        description="SPF record exceeds the RFC 7208 10-DNS-lookup limit or uses the deprecated 'ptr' mechanism.",
        remediation="Flatten or consolidate 'include'/'a'/'mx'/'exists'/'redirect' mechanisms to <= 10 lookups and remove 'ptr'.",
    ),
    Rule(
        id="DNS006",
        title="Missing DMARC record at _dmarc.<zone>",
        severity="error",
        category="email",
        cwe="CWE-290",
        description="Zone has apex mail/SPF records without a '_dmarc' TXT record starting with 'v=DMARC1'.",
        remediation="Publish a '_dmarc' TXT record such as 'v=DMARC1; p=reject; rua=mailto:dmarc@example.com'.",
    ),
    Rule(
        id="DNS007",
        title="Weak DMARC enforcement policy (p=none, sp=none, or pct<100)",
        severity="warning",
        category="email",
        cwe="CWE-290",
        description="DMARC record is in monitor-only mode ('p=none' or 'sp=none') or applies to fewer than 100% of messages ('pct<100').",
        remediation="Advance DMARC policy to 'p=quarantine' or 'p=reject' with 'sp=reject' and 'pct=100'.",
    ),
    Rule(
        id="DNS008",
        title="DMARC record missing aggregate reporting (rua)",
        severity="info",
        category="email",
        cwe="CWE-778",
        description="DMARC record does not include a 'rua=' aggregate reporting URI.",
        remediation="Add 'rua=mailto:dmarc@<domain>' to receive aggregate authentication reports.",
    ),
    Rule(
        id="DNS009",
        title="Weak or test-mode DKIM record",
        severity="warning",
        category="email",
        cwe="CWE-327",
        description="DKIM TXT record enables test mode ('t=y'), weak hash ('h=sha1'), or an undersized RSA public key (<1024 bits).",
        remediation="Remove 't=y', use SHA-256 ('h=sha256'), and rotate to a 2048-bit RSA or Ed25519 DKIM key.",
    ),
    Rule(
        id="DNS010",
        title="Missing CAA record at zone apex",
        severity="warning",
        category="caa",
        cwe="CWE-295",
        description="Zone apex lacks a CAA (Certification Authority Authorization, RFC 8659) record, allowing any public CA to issue certificates.",
        remediation="Add apex CAA records restricting issuance to your chosen CA(s), e.g., 0 issue letsencrypt.org.",
    ),
    Rule(
        id="DNS011",
        title="CAA record missing explicit issuewild policy",
        severity="info",
        category="caa",
        cwe="CWE-295",
        description="Zone defines CAA 'issue' without an explicit 'issuewild' tag to govern wildcard certificate issuance.",
        remediation="Add an explicit CAA 'issuewild' record (e.g., 0 issuewild ; to forbid wildcards or name your CA).",
    ),
    Rule(
        id="DNS012",
        title="Weak or deprecated DNSSEC algorithm",
        severity="error",
        category="dnssec",
        cwe="CWE-327",
        description="DNSKEY, DS, or RRSIG uses a deprecated DNSSEC algorithm (RFC 8624: RSAMD5/1, DSA/3, RSASHA1/5, DSA-NSEC3-SHA1/6, RSASHA1-NSEC3-SHA1/7).",
        remediation="Migrate DNSSEC signing to ECDSA P-256 (algorithm 13), Ed25519 (algorithm 15), or RSA/SHA-256 (algorithm 8).",
    ),
    Rule(
        id="DNS013",
        title="Weak DS record SHA-1 digest type",
        severity="warning",
        category="dnssec",
        cwe="CWE-328",
        description="DS record uses SHA-1 (digest type 1), which is deprecated by RFC 8624.",
        remediation="Publish DS records using SHA-256 (digest type 2) or SHA-384 (digest type 4).",
    ),
    Rule(
        id="DNS014",
        title="Plain NSEC record enables zone walking",
        severity="info",
        category="dnssec",
        cwe="CWE-200",
        description="Zone contains plain NSEC records that allow trivial enumeration of all owner names in the zone.",
        remediation="Use NSEC3 (RFC 5155) with appropriate parameters or online NSEC white lies if zone enumeration is a concern.",
    ),
    Rule(
        id="DNS015",
        title="Incomplete DNSSEC signing chain in zone",
        severity="warning",
        category="dnssec",
        cwe="CWE-345",
        description="Zone contains DNSKEY records without RRSIG signatures, or RRSIG signatures without DNSKEY records.",
        remediation="Ensure signed zones include both active DNSKEY records and valid RRSIG signatures (and matching DS at parent).",
    ),
    Rule(
        id="DNS016",
        title="Potential dangling CNAME / subdomain takeover target",
        severity="error",
        category="takeover",
        cwe="CWE-350",
        description="CNAME points to a third-party cloud hosting endpoint commonly vulnerable to subdomain takeover if unclaimed.",
        remediation="Verify the target service is actively claimed and owned, or remove the stale CNAME record.",
    ),
    Rule(
        id="DNS017",
        title="Wildcard A, AAAA, or CNAME record",
        severity="warning",
        category="zone",
        cwe="CWE-284",
        description="Wildcard DNS record ('*.<zone>') resolves arbitrary subdomains and can widen cookie/CORS/takeover exposure.",
        remediation="Replace broad wildcard records with explicit hostnames wherever feasible.",
    ),
    Rule(
        id="DNS018",
        title="Open AXFR zone transfer (allow-transfer any)",
        severity="error",
        category="bind",
        cwe="CWE-200",
        description="BIND named.conf permits zone transfers from 'any', exposing the entire zone inventory to external hosts.",
        remediation="Restrict 'allow-transfer' to explicit secondary nameserver IPs protected with TSIG keys, or set 'allow-transfer { none; };'.",
    ),
    Rule(
        id="DNS019",
        title="Open DNS recursion in BIND named.conf",
        severity="error",
        category="bind",
        cwe="CWE-406",
        description="BIND named.conf allows recursion from 'any' (or enables recursion without an allow-recursion ACL), enabling DNS amplification attacks.",
        remediation="Set 'recursion no;' on authoritative servers, or restrict 'allow-recursion' to trusted internal subnets.",
    ),
    Rule(
        id="DNS020",
        title="BIND DNSSEC validation disabled or version disclosure",
        severity="warning",
        category="bind",
        cwe="CWE-200",
        description="BIND named.conf disables 'dnssec-validation' or exposes server version without version none.",
        remediation="Set 'dnssec-validation auto;' (on resolvers) and version none in the options block.",
    ),
    Rule(
        id="DNS021",
        title="Anomalous DNS record TTL (0 or > 7 days)",
        severity="warning",
        category="ttl",
        cwe="CWE-664",
        description="Record specifies TTL=0 (disabling caching and increasing origin load) or TTL > 604800s (7 days, slowing incident recovery).",
        remediation="Use practical TTL values (typically 300s to 86400s depending on change velocity).",
    ),
    Rule(
        id="DNS022",
        title="Internal or private IP address leaked in public DNS record",
        severity="error",
        category="privacy",
        cwe="CWE-200",
        description="A or AAAA record publishes an RFC 1918, CGNAT/100.64.0.0/10, loopback, link-local, or IPv6 ULA address.",
        remediation="Move internal hostnames to a split-horizon private DNS zone and remove private IPs from public zone files.",
    ),
    Rule(
        id="DNS023",
        title="Deprecated or information-leaking DNS record type",
        severity="warning",
        category="hygiene",
        cwe="CWE-200",
        description="Zone uses a deprecated or leaky RR type (SPF RR type 99, HINFO, WKS, RP, or ANY).",
        remediation="Use TXT instead of SPF RR type 99, and remove HINFO/WKS/RP records that disclose host OS/hardware.",
    ),
    Rule(
        id="DNS024",
        title="Insufficient nameserver redundancy (< 2 NS records)",
        severity="warning",
        category="hygiene",
        cwe="CWE-693",
        description="Zone defines fewer than 2 NS records, violating RFC 2182 redundancy best practices.",
        remediation="Publish at least two geographically and topologically distinct authoritative NS records.",
    ),
]

RULES: Dict[str, Rule] = {r.id: r for r in RULES_LIST}
