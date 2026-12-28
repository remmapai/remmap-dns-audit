> **Consolidated into flagship RemMap (`v0.11.0+`)**
>
> All rules (`DNS001-DNS024`) and detection logic from `remmap-dns-audit` now live in the unified flagship CLI: **[remmapai/remmap](https://github.com/remmapai/remmap)** (`network` module).
>
> Install & run:
> ```bash
> pip install remmap
> remmap dns <path>
> ```
> This standalone repository is archived for historical reference.

# remmap-dns-audit

Zero-dependency offline DNS security and verification auditor for **BIND RFC 1035 zone files**, **BIND `named.conf`**, **Terraform DNS** (`aws_route53_record`, `cloudflare_record`, `cloudflare_dns_record`, `google_dns_record_set`), and **JSON DNS snapshots**.

Ships with **24 deterministic rules (`DNS001`–`DNS024`)**, inline suppressions, baselines, **SARIF 2.1.0**, **AWS Security Hub ASFF**, a **GitHub Action**, an offline read-only **MCP server**, and an agent-ready **`SKILL.md`**.

## Why remmap-dns-audit

- **100% offline by default, zero runtime dependencies:** Python 3.9+ standard library only — no third-party packages, no telemetry, no network calls unless you explicitly pass `--live-doh <domain>`.
- **Multi-format:** Audits BIND zone files, `named.conf`, Terraform DNS IaC, and JSON DNS exports with one consistent rule set.
- **CI/CD & SIEM native:** Outputs `text`, `json`, `markdown`, `sarif` (GitHub Code Scanning, Elastic, Splunk), and `asff` (AWS Security Hub).
- **Agent-ready:** Built-in read-only stdio MCP server (`remmap-dns-audit --mcp`) and audited `SKILL.md`.

## Installation

```bash
# PyPI
pip install remmap-dns-audit

# Homebrew
brew install remmapai/tap/remmap-dns-audit

# Scoop (Windows)
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-dns-audit

# From source
git clone https://github.com/remmapai/remmap-dns-audit.git
cd remmap-dns-audit
pip install -e .
```

## Quick Start

```bash
# Audit a zone file, named.conf, Terraform directory, or JSON snapshot
remmap-dns-audit audit examples/zone/hardened.zone --fail-on warning

# Emit SARIF 2.1.0 for GitHub Code Scanning / Elastic / Splunk
remmap-dns-audit audit zones/ --format sarif --output dns-audit.sarif

# Emit AWS Security Hub ASFF
remmap-dns-audit audit zones/ --format asff --aws-account-id 123456789012 --aws-region us-east-1 --output dns-audit.asff.json

# Generate and apply a baseline
remmap-dns-audit audit zones/ --write-baseline dns-baseline.json --fail-on none
remmap-dns-audit audit zones/ --baseline dns-baseline.json --fail-on warning

# Opt-in live DNS-over-HTTPS check (SSRF-safe, pinned to Cloudflare DoH)
remmap-dns-audit audit --live-doh example.com --fail-on none

# List all 24 rules
remmap-dns-audit list-rules

# Start offline read-only stdio MCP server
remmap-dns-audit --mcp
```

## GitHub Action

```yaml
- name: Audit DNS configs
  uses: remmapai/remmap-dns-audit@v0.1.0
  with:
    path: infra/dns
    fail-on: error
    sarif-file: dns-audit.sarif
```

## Rule Catalog (`DNS001`–`DNS024`)

| Rule | Severity | Category | Summary |
| --- | --- | --- | --- |
| `DNS001` | ERROR | email | Missing SPF (`v=spf1`) record at zone apex |
| `DNS002` | ERROR | email | Permissive SPF `+all` qualifier |
| `DNS003` | WARNING | email | Weak/incomplete SPF policy (`?all` or missing terminal `all`) |
| `DNS004` | ERROR | email | Duplicate SPF TXT records on the same owner name (RFC 7208 PermError) |
| `DNS005` | WARNING | email | SPF DNS lookup limit exceeded (>10) or deprecated `ptr` mechanism |
| `DNS006` | ERROR | email | Missing DMARC record at `_dmarc.<zone>` |
| `DNS007` | WARNING | email | Weak DMARC enforcement (`p=none`, `sp=none`, or `pct<100`) |
| `DNS008` | INFO | email | DMARC record missing aggregate reporting (`rua=`) |
| `DNS009` | WARNING | email | Weak or test-mode DKIM record (`t=y`, `h=sha1`, or <1024-bit RSA key) |
| `DNS010` | WARNING | caa | Missing CAA record at zone apex |
| `DNS011` | INFO | caa | CAA record missing explicit `issuewild` policy |
| `DNS012` | ERROR | dnssec | Weak/deprecated DNSSEC algorithm (RFC 8624: 1, 3, 5, 6, 7) |
| `DNS013` | WARNING | dnssec | Weak DS record SHA-1 digest type (1) |
| `DNS014` | INFO | dnssec | Plain NSEC record enables zone walking |
| `DNS015` | WARNING | dnssec | Incomplete DNSSEC signing chain (DNSKEY without RRSIG or vice versa) |
| `DNS016` | ERROR | takeover | Potential dangling CNAME / subdomain takeover cloud endpoint |
| `DNS017` | WARNING | zone | Wildcard `A`, `AAAA`, or `CNAME` record |
| `DNS018` | ERROR | bind | Open AXFR zone transfer (`allow-transfer { any; }`) in `named.conf` |
| `DNS019` | ERROR | bind | Open DNS recursion in `named.conf` |
| `DNS020` | WARNING | bind | BIND `dnssec-validation no;` or server version disclosure |
| `DNS021` | WARNING | ttl | Anomalous TTL (`0` or `> 604800s` on non-NS/SOA records) |
| `DNS022` | ERROR | privacy | Internal/private IP (RFC 1918, `100.64.0.0/10`, loopback, ULA) leaked in public DNS |
| `DNS023` | WARNING | hygiene | Deprecated or leaky RR type (`SPF` RR99, `HINFO`, `WKS`, `RP`, `ANY`) |
| `DNS024` | WARNING | hygiene | Insufficient nameserver redundancy (`< 2` apex NS records) |

## Inline Suppressions

Place a comment on the finding line or the line immediately above it:

```bind
; remmap-dns-audit: ignore DNS016
docs IN CNAME myorg.github.io.
```

```hcl
# remmap-dns-audit: ignore DNS017
resource "aws_route53_record" "wildcard" { ... }
```

## License

MIT License — RemMap (`contact@remmap.com`). More free open-source security tools at [remmap.com/tools](https://remmap.com/tools).
