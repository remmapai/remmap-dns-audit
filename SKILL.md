---
name: remmap-dns-audit
description: Audit BIND zone files, named.conf, Terraform DNS resources, and JSON DNS snapshots offline for SPF, DMARC, DKIM, CAA, DNSSEC, takeover, and IP-leak risks.
---

# remmap-dns-audit

Zero-dependency Python 3.9+ offline DNS security and verification auditor.

## When to use

- Reviewing BIND RFC 1035 zone files, `named.conf`, Terraform DNS modules (`aws_route53_record`, `cloudflare_record`, `google_dns_record_set`), or JSON DNS snapshots.
- Checking SPF, DMARC, DKIM, CAA, DNSSEC algorithms and digests, dangling CNAME takeover targets, open AXFR or recursion, and leaked RFC 1918 private IPs before deployment.
- Gating DNS infrastructure pull requests with SARIF 2.1.0, AWS Security Hub ASFF, and baselines.
- Auditing DNS configurations inside an AI agent via the offline read-only stdio MCP server (`remmap-dns-audit --mcp`).

## Commands

```bash
remmap-dns-audit audit zones/ --fail-on warning
remmap-dns-audit audit zones/ --format sarif --output dns-audit.sarif
remmap-dns-audit audit zones/ --format asff --output dns-audit.asff.json
remmap-dns-audit list-rules
remmap-dns-audit --mcp
```

## Inline suppression

Add `; remmap-dns-audit: ignore DNS016` (zone files) or `# remmap-dns-audit: ignore DNS016` (Terraform/BIND) on the finding line or immediately above it.
