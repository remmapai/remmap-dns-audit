"""Offline DNS security audit engine for BIND zones, named.conf, Terraform DNS, and JSON snapshots."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .rules import Finding, RULES

IGNORE_RE = re.compile(
    r"(?:;|#|//)\s*remmap-dns-audit:\s*ignore\s+([A-Za-z0-9_,\s-]+)",
    re.IGNORECASE,
)

TTL_UNIT_MULT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}

WEAK_DNSSEC_ALGS = {1, 3, 5, 6, 7}

TAKEOVER_SUFFIXES = (
    ".github.io",
    ".herokuapp.com",
    ".herokudns.com",
    ".s3.amazonaws.com",
    ".s3-website-us-east-1.amazonaws.com",
    ".s3-website-us-west-2.amazonaws.com",
    ".s3-website-eu-west-1.amazonaws.com",
    ".azurewebsites.net",
    ".cloudapp.net",
    ".cloudapp.azure.com",
    ".trafficmanager.net",
    ".blob.core.windows.net",
    ".cloudfront.net",
    ".netlify.app",
    ".netlify.com",
    ".vercel.app",
    ".pantheonsite.io",
    ".zendesk.com",
    ".myshopify.com",
    ".unbouncepages.com",
    ".bitbucket.io",
    ".ghost.io",
    ".surge.sh",
    ".fastly.net",
    ".wpengine.com",
)

DEPRECATED_RR_TYPES = {"SPF", "HINFO", "WKS", "RP", "ANY"}

KNOWN_RR_TYPES = {
    "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA", "SRV", "PTR",
    "DNSKEY", "DS", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "TLSA", "SSHFP",
    "NAPTR", "HTTPS", "SVCB", "SPF", "HINFO", "WKS", "RP", "ANY", "LOC", "CERT",
}

CLASS_TOKENS = {"IN", "CH", "HS", "CS"}

FQDN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "dist", "build"}


@dataclass
class DNSRecord:
    owner: str
    rtype: str
    rdata: str
    ttl: Optional[int]
    line: int
    zone: str = ""
    raw: str = ""


def parse_ttl(token: str) -> Optional[int]:
    t = token.strip().lower()
    if not t:
        return None
    if t.isdigit():
        return int(t)
    total = 0
    pos = 0
    for m in re.finditer(r"(\d+)([smhdw])", t):
        if m.start() != pos:
            return None
        total += int(m.group(1)) * TTL_UNIT_MULT[m.group(2)]
        pos = m.end()
    if pos == len(t) and pos > 0:
        return total
    return None


def _normalize_name(name: str, origin: str) -> str:
    n = name.strip().lower()
    orig = origin.strip().lower().rstrip(".")
    if not n or n == "@":
        return orig or "@"
    if n.endswith("."):
        return n.rstrip(".")
    if orig and not n.endswith(f".{orig}") and n != orig:
        return f"{n}.{orig}"
    return n


def _is_apex(owner: str, origin: str) -> bool:
    o = owner.strip().lower().rstrip(".")
    orig = origin.strip().lower().rstrip(".")
    return o == "@" or (bool(orig) and o == orig)


def _extract_inline_ignores(lines: Sequence[str]) -> Dict[int, Set[str]]:
    ignores: Dict[int, Set[str]] = {}
    for idx, line in enumerate(lines, start=1):
        m = IGNORE_RE.search(line)
        if m:
            rules = {tok.strip().upper() for tok in re.split(r"[,\s]+", m.group(1)) if tok.strip()}
            ignores.setdefault(idx, set()).update(rules)
            ignores.setdefault(idx + 1, set()).update(rules)
    return ignores


def _strip_zone_comment(line: str) -> str:
    in_quote = False
    escaped = False
    out = []
    for ch in line:
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == "\\":
            out.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            out.append(ch)
            continue
        if ch == ";" and not in_quote:
            break
        out.append(ch)
    return "".join(out)


def _unquote_txt(rdata: str) -> str:
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', rdata)
    if parts:
        return "".join(p.replace('\\"', '"').replace("\\\\", "\\") for p in parts)
    return rdata.strip()


def _fingerprint(rule_id: str, file_path: str, line: int, message: str) -> str:
    raw = f"{rule_id}|{file_path}|{line}|{message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str = "",
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=rule.severity,
        category=rule.category,
        file=file_path,
        line=line,
        message=message,
        evidence=evidence[:240],
        remediation=rule.remediation,
        fingerprint=_fingerprint(rule_id, file_path, line, message),
    )


def detect_format(path: Path, text: str) -> str:
    name = path.name.lower()
    suffix = path.suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix == ".tf":
        return "terraform"
    if "named.conf" in name or (suffix == ".conf" and re.search(r"\b(options|allow-transfer|allow-recursion|dnssec-validation)\b", text)):
        return "bind_conf"
    if suffix in (".zone", ".db", ".bind"):
        return "zone"
    if re.search(r'resource\s+"(?:aws_route53_record|cloudflare_record|cloudflare_dns_record|google_dns_record_set)"', text):
        return "terraform"
    if re.search(r"\b(options\s*\{|allow-transfer\s*\{|allow-recursion\s*\{)", text):
        return "bind_conf"
    if re.search(r"(^\$ORIGIN\b|^\$TTL\b|\bIN\s+(?:SOA|NS|A|AAAA|MX|TXT|CNAME|CAA|DNSKEY|DS)\b)", text, re.MULTILINE):
        return "zone"
    return "unknown"


def parse_zone_file(text: str, default_origin: str = "") -> Tuple[str, List[DNSRecord]]:
    origin = default_origin.strip().lower().rstrip(".")
    default_ttl: Optional[int] = None
    last_owner = "@"
    records: List[DNSRecord] = []

    raw_lines = text.splitlines()
    logical_entries: List[Tuple[int, str, bool]] = []
    buf: List[str] = []
    buf_start = 1
    buf_leading_ws = False
    paren_depth = 0

    for lineno, raw_line in enumerate(raw_lines, start=1):
        cleaned = _strip_zone_comment(raw_line)
        if not cleaned.strip():
            continue
        if paren_depth == 0:
            buf_start = lineno
            buf_leading_ws = bool(cleaned and cleaned[0] in (" ", "\t"))
            buf = []
        in_q = False
        esc = False
        for ch in cleaned:
            if esc:
                esc = False
                continue
            if ch == "\\":
                esc = True
                continue
            if ch == '"':
                in_q = not in_q
            elif not in_q:
                if ch == "(":
                    paren_depth += 1
                elif ch == ")" and paren_depth > 0:
                    paren_depth -= 1
        buf.append(cleaned.strip())
        if paren_depth == 0:
            joined = " ".join(buf)
            joined = re.sub(r"[()]", " ", joined)
            logical_entries.append((buf_start, joined, buf_leading_ws))

    for lineno, entry, leading_ws in logical_entries:
        m_orig = re.match(r"^\$ORIGIN\s+(\S+)", entry, re.IGNORECASE)
        if m_orig:
            origin = m_orig.group(1).strip().lower().rstrip(".")
            continue
        m_ttl = re.match(r"^\$TTL\s+(\S+)", entry, re.IGNORECASE)
        if m_ttl:
            default_ttl = parse_ttl(m_ttl.group(1))
            continue
        if entry.startswith("$"):
            continue

        tokens = re.findall(r'"(?:[^"\\]|\\.)*"|\S+', entry)
        if len(tokens) < 2:
            continue

        idx = 0
        if leading_ws:
            owner_tok = last_owner
        else:
            owner_tok = tokens[0]
            idx = 1
            last_owner = owner_tok

        rec_ttl: Optional[int] = default_ttl
        for _ in range(2):
            if idx >= len(tokens):
                break
            tok = tokens[idx]
            if tok.upper() in CLASS_TOKENS:
                idx += 1
                continue
            parsed_ttl = parse_ttl(tok)
            if parsed_ttl is not None:
                rec_ttl = parsed_ttl
                idx += 1
                continue
            break

        if idx >= len(tokens):
            continue
        rtype = tokens[idx].upper()
        if rtype not in KNOWN_RR_TYPES:
            continue
        idx += 1
        rdata = " ".join(tokens[idx:]).strip()
        if not rdata:
            continue

        if not origin and owner_tok.endswith(".") and owner_tok != ".":
            origin = owner_tok.rstrip(".").lower()

        norm_owner = _normalize_name(owner_tok, origin)
        records.append(
            DNSRecord(
                owner=norm_owner,
                rtype=rtype,
                rdata=rdata,
                ttl=rec_ttl,
                line=lineno,
                zone=origin or norm_owner,
                raw=entry,
            )
        )

    return origin, records


def parse_terraform_dns(text: str) -> Tuple[str, List[DNSRecord]]:
    records: List[DNSRecord] = []
    origin = ""
    res_re = re.compile(
        r'resource\s+"(aws_route53_record|cloudflare_record|cloudflare_dns_record|google_dns_record_set)"\s+"[^"]+"\s*\{',
        re.MULTILINE,
    )
    for m in res_re.finditer(text):
        start_line = text[: m.start()].count("\n") + 1
        depth = 0
        pos = m.end() - 1
        end = len(text)
        while pos < len(text):
            ch = text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = pos
                    break
            pos += 1
        block = text[m.start() : end + 1]

        name_m = re.search(r'\bname\s*=\s*"([^"]+)"', block)
        type_m = re.search(r'\btype\s*=\s*"([^"]+)"', block)
        ttl_m = re.search(r'\bttl\s*=\s*(\d+)', block)
        if not name_m or not type_m:
            continue
        owner = name_m.group(1).strip().lower().rstrip(".")
        rtype = type_m.group(1).strip().upper()
        ttl = int(ttl_m.group(1)) if ttl_m else None

        if not origin and owner not in ("@", "*") and not owner.startswith("_") and not owner.startswith("*."):
            parts = owner.split(".")
            if len(parts) >= 2:
                origin = ".".join(parts[-2:])

        values: List[str] = []
        val_m = re.search(r'\b(?:value|content)\s*=\s*"((?:[^"\\]|\\.)*)"', block)
        if val_m:
            values.append(val_m.group(1).replace('\\"', '"'))
        list_m = re.search(r'\b(?:records|rrdatas)\s*=\s*\[(.*?)\]', block, re.DOTALL)
        if list_m:
            for item in re.findall(r'"((?:[^"\\]|\\.)*)"', list_m.group(1)):
                values.append(item.replace('\\"', '"'))

        for v in values:
            records.append(
                DNSRecord(
                    owner=_normalize_name(owner, origin),
                    rtype=rtype,
                    rdata=v,
                    ttl=ttl,
                    line=start_line,
                    zone=origin,
                    raw=f"{owner} {rtype} {v}",
                )
            )
    return origin, records


def parse_json_snapshot(text: str) -> List[Tuple[str, List[DNSRecord]]]:
    data = json.loads(text)
    zones_out: List[Tuple[str, List[DNSRecord]]] = []

    def _convert_records(zone_name: str, items: List[Dict[str, Any]]) -> Tuple[str, List[DNSRecord]]:
        orig = zone_name.strip().lower().rstrip(".")
        recs: List[DNSRecord] = []
        for idx, item in enumerate(items, start=1):
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or item.get("owner") or "@")
            rtype = str(item.get("type") or item.get("rtype") or "").upper()
            val = item.get("value") if "value" in item else item.get("rdata", "")
            ttl_raw = item.get("ttl")
            ttl = int(ttl_raw) if isinstance(ttl_raw, int) else (parse_ttl(str(ttl_raw)) if ttl_raw is not None else None)
            line = int(item.get("line", idx))
            if not rtype:
                continue
            vals = val if isinstance(val, list) else [val]
            for v in vals:
                recs.append(
                    DNSRecord(
                        owner=_normalize_name(name, orig),
                        rtype=rtype,
                        rdata=str(v),
                        ttl=ttl,
                        line=line,
                        zone=orig,
                        raw=f"{name} {rtype} {v}",
                    )
                )
        return orig, recs

    if isinstance(data, dict) and isinstance(data.get("zones"), list):
        for z in data["zones"]:
            if isinstance(z, dict):
                zones_out.append(_convert_records(str(z.get("zone") or z.get("origin") or ""), z.get("records", [])))
    elif isinstance(data, dict) and isinstance(data.get("records"), list):
        zones_out.append(_convert_records(str(data.get("zone") or data.get("origin") or ""), data["records"]))
    elif isinstance(data, list):
        zones_out.append(_convert_records("", data))
    return zones_out


_RFC1918_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_IPV6_ULA_NET = ipaddress.IPv6Network("fc00::/7")


def _check_private_ip(addr_str: str) -> Optional[str]:
    try:
        ip = ipaddress.ip_address(addr_str.strip())
    except ValueError:
        return None
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_unspecified:
        return "unspecified"
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NET:
            return "CGNAT/Tailscale (100.64.0.0/10)"
        for net in _RFC1918_NETS:
            if ip in net:
                return "RFC 1918 private"
    elif isinstance(ip, ipaddress.IPv6Address):
        if ip in _IPV6_ULA_NET:
            return "IPv6 ULA (fc00::/7)"
    return None


def _count_spf_lookups(spf: str) -> Tuple[int, bool]:
    tokens = spf.split()
    lookups = 0
    has_ptr = False
    for tok in tokens[1:]:
        t = tok.lstrip("+-~?").lower()
        if t.startswith("include:") or t.startswith("exists:") or t.startswith("redirect="):
            lookups += 1
        elif t == "a" or t.startswith("a:") or t.startswith("a/"):
            lookups += 1
        elif t == "mx" or t.startswith("mx:") or t.startswith("mx/"):
            lookups += 1
        elif t == "ptr" or t.startswith("ptr:"):
            lookups += 1
            has_ptr = True
    return lookups, has_ptr


def audit_records(origin: str, records: List[DNSRecord], file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    if not records:
        return findings

    orig = origin.strip().lower().rstrip(".")
    if not orig:
        for r in records:
            if r.rtype in ("SOA", "NS") and r.owner != "@":
                orig = r.owner
                break

    spf_by_owner: Dict[str, List[Tuple[DNSRecord, str]]] = {}
    has_apex_mail_or_host = False
    has_apex_dmarc = False
    has_apex_caa = False
    has_caa_issue = False
    has_caa_issuewild = False
    caa_line = 1
    has_dnskey = False
    has_rrsig = False
    dnskey_line = 1
    rrsig_line = 1
    ns_records: List[DNSRecord] = []

    for rec in records:
        txt_val = _unquote_txt(rec.rdata) if rec.rtype == "TXT" else rec.rdata.strip()
        is_apex = _is_apex(rec.owner, orig)

        if is_apex and rec.rtype in ("SOA", "A", "AAAA", "MX", "NS"):
            has_apex_mail_or_host = True

        if rec.rtype in DEPRECATED_RR_TYPES:
            findings.append(
                _make_finding(
                    "DNS023",
                    file_path,
                    rec.line,
                    f"Record '{rec.owner}' uses deprecated or information-leaking RR type {rec.rtype}.",
                    evidence=rec.raw or f"{rec.owner} {rec.rtype} {rec.rdata}",
                )
            )

        if rec.ttl is not None:
            if rec.ttl == 0:
                findings.append(
                    _make_finding(
                        "DNS021",
                        file_path,
                        rec.line,
                        f"Record '{rec.owner}' ({rec.rtype}) has TTL=0, disabling DNS caching.",
                        evidence=f"TTL={rec.ttl}",
                    )
                )
            elif rec.ttl > 604800 and rec.rtype not in ("SOA", "NS"):
                findings.append(
                    _make_finding(
                        "DNS021",
                        file_path,
                        rec.line,
                        f"Record '{rec.owner}' ({rec.rtype}) has excessively long TTL ({rec.ttl}s > 604800s).",
                        evidence=f"TTL={rec.ttl}",
                    )
                )

        if rec.rtype in ("A", "AAAA", "CNAME") and (rec.owner == "*" or rec.owner.startswith("*.")):
            findings.append(
                _make_finding(
                    "DNS017",
                    file_path,
                    rec.line,
                    f"Wildcard {rec.rtype} record '{rec.owner}' resolves arbitrary subdomains.",
                    evidence=f"{rec.owner} {rec.rtype} {rec.rdata}",
                )
            )

        if rec.rtype in ("A", "AAAA"):
            reason = _check_private_ip(rec.rdata.split()[0])
            if reason:
                findings.append(
                    _make_finding(
                        "DNS022",
                        file_path,
                        rec.line,
                        f"Public DNS {rec.rtype} record '{rec.owner}' leaks {reason} IP address {rec.rdata.split()[0]}.",
                        evidence=f"{rec.owner} {rec.rtype} {rec.rdata}",
                    )
                )

        if rec.rtype == "CNAME":
            target = rec.rdata.strip().lower().rstrip(".")
            for suf in TAKEOVER_SUFFIXES:
                if target.endswith(suf):
                    findings.append(
                        _make_finding(
                            "DNS016",
                            file_path,
                            rec.line,
                            f"CNAME '{rec.owner}' points to takeover-prone cloud endpoint '{target}' (matches *{suf}).",
                            evidence=f"{rec.owner} CNAME {target}",
                        )
                    )
                    break

        if rec.rtype == "NS" and is_apex:
            ns_records.append(rec)

        if rec.rtype == "CAA" and is_apex:
            has_apex_caa = True
            caa_line = rec.line
            low = rec.rdata.lower()
            if re.search(r"\bissuewild\b", low):
                has_caa_issuewild = True
            elif re.search(r"\bissue\b", low):
                has_caa_issue = True

        if rec.rtype == "DNSKEY":
            has_dnskey = True
            dnskey_line = rec.line
            parts = rec.rdata.split()
            if len(parts) >= 3 and parts[2].isdigit():
                alg = int(parts[2])
                if alg in WEAK_DNSSEC_ALGS:
                    findings.append(
                        _make_finding(
                            "DNS012",
                            file_path,
                            rec.line,
                            f"DNSKEY for '{rec.owner}' uses deprecated DNSSEC algorithm {alg}.",
                            evidence=f"DNSKEY algorithm={alg}",
                        )
                    )
        elif rec.rtype == "DS":
            parts = rec.rdata.split()
            if len(parts) >= 3:
                if parts[1].isdigit() and int(parts[1]) in WEAK_DNSSEC_ALGS:
                    findings.append(
                        _make_finding(
                            "DNS012",
                            file_path,
                            rec.line,
                            f"DS record for '{rec.owner}' uses deprecated DNSSEC algorithm {parts[1]}.",
                            evidence=f"DS algorithm={parts[1]}",
                        )
                    )
                if parts[2].isdigit() and int(parts[2]) == 1:
                    findings.append(
                        _make_finding(
                            "DNS013",
                            file_path,
                            rec.line,
                            f"DS record for '{rec.owner}' uses deprecated SHA-1 digest type 1.",
                            evidence="DS digest_type=1",
                        )
                    )
        elif rec.rtype == "RRSIG":
            has_rrsig = True
            rrsig_line = rec.line
            parts = rec.rdata.split()
            if len(parts) >= 2 and parts[1].isdigit():
                alg = int(parts[1])
                if alg in WEAK_DNSSEC_ALGS:
                    findings.append(
                        _make_finding(
                            "DNS012",
                            file_path,
                            rec.line,
                            f"RRSIG for '{rec.owner}' uses deprecated DNSSEC algorithm {alg}.",
                            evidence=f"RRSIG algorithm={alg}",
                        )
                    )
        elif rec.rtype == "NSEC":
            findings.append(
                _make_finding(
                    "DNS014",
                    file_path,
                    rec.line,
                    f"Plain NSEC record on '{rec.owner}' permits DNS zone walking.",
                    evidence=f"{rec.owner} NSEC ...",
                )
            )

        if rec.rtype == "TXT":
            low_txt = txt_val.strip().lower()
            if low_txt.startswith("v=spf1"):
                spf_by_owner.setdefault(rec.owner, []).append((rec, txt_val))
                tokens = low_txt.split()
                if "+all" in tokens or "all" in tokens:
                    findings.append(
                        _make_finding(
                            "DNS002",
                            file_path,
                            rec.line,
                            f"SPF record on '{rec.owner}' uses permissive '+all' (or bare 'all') qualifier.",
                            evidence=txt_val,
                        )
                    )
                elif "?all" in tokens:
                    findings.append(
                        _make_finding(
                            "DNS003",
                            file_path,
                            rec.line,
                            f"SPF record on '{rec.owner}' uses neutral '?all' qualifier.",
                            evidence=txt_val,
                        )
                    )
                elif not any(t in ("-all", "~all") or t.startswith("redirect=") for t in tokens[1:]):
                    findings.append(
                        _make_finding(
                            "DNS003",
                            file_path,
                            rec.line,
                            f"SPF record on '{rec.owner}' is missing a terminal '-all'/'~all' or 'redirect=' mechanism.",
                            evidence=txt_val,
                        )
                    )

                lookups, has_ptr = _count_spf_lookups(txt_val)
                if lookups > 10 or has_ptr:
                    reasons = []
                    if lookups > 10:
                        reasons.append(f"{lookups} DNS-querying mechanisms (>10 RFC 7208 limit)")
                    if has_ptr:
                        reasons.append("deprecated 'ptr' mechanism")
                    findings.append(
                        _make_finding(
                            "DNS005",
                            file_path,
                            rec.line,
                            f"SPF record on '{rec.owner}' has {' and '.join(reasons)}.",
                            evidence=txt_val,
                        )
                    )

            elif low_txt.startswith("v=dmarc1") or rec.owner.startswith("_dmarc"):
                if rec.owner == "_dmarc" or (orig and rec.owner == f"_dmarc.{orig}") or rec.owner.startswith("_dmarc."):
                    has_apex_dmarc = True
                tags: Dict[str, str] = {}
                for part in txt_val.split(";"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        tags[k.strip().lower()] = v.strip().lower()
                p_val = tags.get("p", "")
                sp_val = tags.get("sp", "")
                pct_val = tags.get("pct", "100")
                weak_reasons = []
                if p_val == "none":
                    weak_reasons.append("p=none")
                if sp_val == "none":
                    weak_reasons.append("sp=none")
                if pct_val.isdigit() and int(pct_val) < 100:
                    weak_reasons.append(f"pct={pct_val}")
                if weak_reasons:
                    findings.append(
                        _make_finding(
                            "DNS007",
                            file_path,
                            rec.line,
                            f"DMARC record on '{rec.owner}' has weak enforcement ({', '.join(weak_reasons)}).",
                            evidence=txt_val,
                        )
                    )
                if "rua" not in tags or not tags["rua"]:
                    findings.append(
                        _make_finding(
                            "DNS008",
                            file_path,
                            rec.line,
                            f"DMARC record on '{rec.owner}' is missing an aggregate reporting URI ('rua=').",
                            evidence=txt_val,
                        )
                    )

            elif "._domainkey" in rec.owner or low_txt.startswith("v=dkim1"):
                tags = {}
                for part in txt_val.split(";"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        tags[k.strip().lower()] = v.strip()
                t_flag = tags.get("t", "").lower()
                h_flag = tags.get("h", "").lower()
                k_flag = tags.get("k", "rsa").lower()
                p_flag = tags.get("p", "")
                dkim_issues = []
                if "y" in t_flag.split(":"):
                    dkim_issues.append("test mode enabled (t=y)")
                if "sha1" in h_flag.split(":"):
                    dkim_issues.append("weak hash algorithm (h=sha1)")
                if k_flag == "rsa" and p_flag:
                    try:
                        der = base64.b64decode(re.sub(r"\s+", "", p_flag), validate=False)
                        if 0 < len(der) < 140:
                            dkim_issues.append(f"undersized RSA public key ({len(der)} DER bytes, <1024-bit)")
                    except Exception:
                        pass
                if dkim_issues:
                    findings.append(
                        _make_finding(
                            "DNS009",
                            file_path,
                            rec.line,
                            f"DKIM record on '{rec.owner}' is weak: {'; '.join(dkim_issues)}.",
                            evidence=txt_val,
                        )
                    )

    for owner, spf_list in spf_by_owner.items():
        if len(spf_list) > 1:
            findings.append(
                _make_finding(
                    "DNS004",
                    file_path,
                    spf_list[1][0].line,
                    f"Owner '{owner}' has {len(spf_list)} SPF TXT records (RFC 7208 PermError).",
                    evidence=spf_list[1][1],
                )
            )

    apex_has_spf = any(_is_apex(o, orig) for o in spf_by_owner.keys())
    if has_apex_mail_or_host:
        if not apex_has_spf:
            findings.append(
                _make_finding(
                    "DNS001",
                    file_path,
                    1,
                    f"Zone '{orig or '@'}' has apex records but no SPF (v=spf1) TXT record.",
                )
            )
        if not has_apex_dmarc:
            findings.append(
                _make_finding(
                    "DNS006",
                    file_path,
                    1,
                    f"Zone '{orig or '@'}' is missing a DMARC record at '_dmarc.{orig or '<zone>'}'.",
                )
            )
        if not has_apex_caa:
            findings.append(
                _make_finding(
                    "DNS010",
                    file_path,
                    1,
                    f"Zone '{orig or '@'}' is missing a CAA record at the zone apex.",
                )
            )
        elif has_caa_issue and not has_caa_issuewild:
            findings.append(
                _make_finding(
                    "DNS011",
                    file_path,
                    caa_line,
                    f"Zone '{orig or '@'}' defines CAA 'issue' without an explicit 'issuewild' policy.",
                )
            )

    if has_dnskey and not has_rrsig:
        findings.append(
            _make_finding(
                "DNS015",
                file_path,
                dnskey_line,
                f"Zone '{orig or '@'}' contains DNSKEY records without corresponding RRSIG signatures.",
            )
        )
    elif has_rrsig and not has_dnskey:
        findings.append(
            _make_finding(
                "DNS015",
                file_path,
                rrsig_line,
                f"Zone '{orig or '@'}' contains RRSIG records without corresponding DNSKEY records.",
            )
        )

    has_soa = any(r.rtype == "SOA" for r in records)
    if (has_soa or ns_records) and len(ns_records) < 2:
        findings.append(
            _make_finding(
                "DNS024",
                file_path,
                ns_records[0].line if ns_records else 1,
                f"Zone '{orig or '@'}' defines {len(ns_records)} apex NS record(s); at least 2 are required for redundancy.",
            )
        )

    return findings


def audit_bind_conf(text: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = text.splitlines()

    has_recursion_yes = False
    recursion_yes_line = 1
    has_allow_recursion = False
    has_version_none = False
    options_line = 0

    for lineno, raw in enumerate(lines, start=1):
        line = re.sub(r"(?://|#).*$", "", raw).strip()
        if not line:
            continue
        low = line.lower()

        if re.match(r"^options\s*\{", low):
            options_line = lineno

        if re.search(r"\ballow-transfer\s*\{[^}]*\bany\b", low):
            findings.append(
                _make_finding(
                    "DNS018",
                    file_path,
                    lineno,
                    "BIND named.conf permits open AXFR zone transfer ('allow-transfer { any; }').",
                    evidence=line,
                )
            )

        if re.search(r"\ballow-recursion\s*\{", low):
            has_allow_recursion = True
            if re.search(r"\ballow-recursion\s*\{[^}]*\bany\b", low):
                findings.append(
                    _make_finding(
                        "DNS019",
                        file_path,
                        lineno,
                        "BIND named.conf allows open DNS recursion ('allow-recursion { any; }').",
                        evidence=line,
                    )
                )
        if re.search(r"\brecursion\s+yes\s*;", low):
            has_recursion_yes = True
            recursion_yes_line = lineno

        if re.search(r"\bdnssec-validation\s+no\s*;", low):
            findings.append(
                _make_finding(
                    "DNS020",
                    file_path,
                    lineno,
                    "BIND named.conf disables DNSSEC validation ('dnssec-validation no;').",
                    evidence=line,
                )
            )
        if re.search(r'\bversion\s+"none"\s*;', low) or re.search(r"\bversion\s+none\s*;", low):
            has_version_none = True

    if has_recursion_yes and not has_allow_recursion:
        findings.append(
            _make_finding(
                "DNS019",
                file_path,
                recursion_yes_line,
                "BIND named.conf enables 'recursion yes;' without a restrictive 'allow-recursion' ACL.",
                evidence="recursion yes;",
            )
        )

    if options_line and not has_version_none:
        findings.append(
            _make_finding(
                "DNS020",
                file_path,
                options_line,
                "BIND options block does not hide server version ('version \"none\";').",
                evidence="options { ... }",
            )
        )

    return findings


def fetch_live_doh_records(domain: str, timeout: float = 5.0) -> Tuple[str, List[DNSRecord]]:
    """Opt-in SSRF-safe DNS-over-HTTPS query against pinned Cloudflare DoH (1.1.1.1)."""
    d = domain.strip().lower().rstrip(".")
    if not FQDN_RE.match(d) or d.endswith(".local") or d.endswith(".internal") or d.endswith(".localhost"):
        raise ValueError(f"Invalid or non-public domain for live DoH check: {domain!r}")

    records: List[DNSRecord] = []
    qtypes = ["SOA", "NS", "A", "AAAA", "MX", "TXT", "CAA", "DNSKEY", "DS"]
    line_num = 0
    for qtype in qtypes:
        qs = urllib.parse.urlencode({"name": d, "type": qtype})
        url = f"https://cloudflare-dns.com/dns-query?{qs}"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "remmap-dns-audit/0.1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(262144).decode("utf-8", errors="replace")
        payload = json.loads(raw)
        for ans in payload.get("Answer") or []:
            line_num += 1
            records.append(
                DNSRecord(
                    owner=str(ans.get("name", d)).lower().rstrip("."),
                    rtype=qtype,
                    rdata=str(ans.get("data", "")),
                    ttl=int(ans.get("TTL", 300)),
                    line=line_num,
                    zone=d,
                    raw=f"{ans.get('name')} {qtype} {ans.get('data')}",
                )
            )
    qs = urllib.parse.urlencode({"name": f"_dmarc.{d}", "type": "TXT"})
    req = urllib.request.Request(
        f"https://cloudflare-dns.com/dns-query?{qs}",
        headers={"Accept": "application/dns-json", "User-Agent": "remmap-dns-audit/0.1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read(262144).decode("utf-8", errors="replace"))
    for ans in payload.get("Answer") or []:
        line_num += 1
        records.append(
            DNSRecord(
                owner=f"_dmarc.{d}",
                rtype="TXT",
                rdata=str(ans.get("data", "")),
                ttl=int(ans.get("TTL", 300)),
                line=line_num,
                zone=d,
                raw=f"_dmarc.{d} TXT {ans.get('data')}",
            )
        )
    return d, records


def load_baseline(path: str) -> Set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(x) for x in data["fingerprints"]}
    if isinstance(data, list):
        return {str(x) for x in data}
    return set()


def save_baseline(path: str, findings: Sequence[Finding]) -> None:
    payload = {
        "tool": "remmap-dns-audit",
        "fingerprints": sorted({f.fingerprint for f in findings}),
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _collect_files(paths: Sequence[str]) -> List[Path]:
    files: List[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_file():
            files.append(p)
        else:
            for root, dirs, filenames in os.walk(p):
                dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
                for fn in sorted(filenames):
                    fp = Path(root) / fn
                    if fp.suffix.lower() in (".zone", ".db", ".bind", ".conf", ".tf", ".json") or "named.conf" in fn.lower():
                        files.append(fp)
    return files


def audit_text(
    text: str,
    file_path: str = "<memory>",
    fmt: str = "auto",
    ignore_rules: Optional[Set[str]] = None,
) -> List[Finding]:
    lines = text.splitlines()
    inline_ignores = _extract_inline_ignores(lines)
    detected = fmt if fmt != "auto" else detect_format(Path(file_path), text)
    raw_findings: List[Finding] = []

    if detected == "bind_conf":
        raw_findings.extend(audit_bind_conf(text, file_path))
    elif detected == "zone":
        origin, recs = parse_zone_file(text)
        raw_findings.extend(audit_records(origin, recs, file_path))
    elif detected == "terraform":
        origin, recs = parse_terraform_dns(text)
        raw_findings.extend(audit_records(origin, recs, file_path))
    elif detected == "json":
        for origin, recs in parse_json_snapshot(text):
            raw_findings.extend(audit_records(origin, recs, file_path))

    ignore_set = {r.upper() for r in (ignore_rules or set())}
    filtered: List[Finding] = []
    for f in raw_findings:
        if f.rule_id in ignore_set:
            continue
        if f.rule_id in inline_ignores.get(f.line, set()):
            continue
        filtered.append(f)
    return filtered


def audit_paths(
    paths: Sequence[str],
    *,
    fmt: str = "auto",
    baseline_path: Optional[str] = None,
    ignore_rules: Optional[Set[str]] = None,
    live_doh_domain: Optional[str] = None,
) -> Dict[str, Any]:
    all_findings: List[Finding] = []
    files_scanned = 0

    if paths:
        files = _collect_files(paths)
        for fp in files:
            text = fp.read_text(encoding="utf-8", errors="replace")
            detected = fmt if fmt != "auto" else detect_format(fp, text)
            if detected == "unknown":
                continue
            files_scanned += 1
            all_findings.extend(audit_text(text, file_path=str(fp), fmt=detected, ignore_rules=ignore_rules))

    if live_doh_domain:
        origin, recs = fetch_live_doh_records(live_doh_domain)
        files_scanned += 1
        ignore_set = {r.upper() for r in (ignore_rules or set())}
        for f in audit_records(origin, recs, f"doh://{origin}"):
            if f.rule_id not in ignore_set:
                all_findings.append(f)

    suppressed = 0
    if baseline_path:
        baseline = load_baseline(baseline_path)
        kept: List[Finding] = []
        for f in all_findings:
            if f.fingerprint in baseline:
                suppressed += 1
            else:
                kept.append(f)
        all_findings = kept

    return {
        "files_scanned": files_scanned,
        "findings": all_findings,
        "suppressed_by_baseline": suppressed,
    }
