"""Offline read-only stdio MCP server (JSON-RPC 2.0) for remmap-dns-audit."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .engine import audit_paths, audit_text
from .report import count_severities
from .rules import RULES_LIST

TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "audit_dns_path",
        "description": "Audit a BIND zone file, named.conf, Terraform DNS file, JSON snapshot, or directory offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File or directory path to audit."},
                "format": {
                    "type": "string",
                    "enum": ["auto", "zone", "bind_conf", "terraform", "json"],
                    "default": "auto",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_dns_content",
        "description": "Audit inline DNS zone, named.conf, Terraform DNS, or JSON snapshot text offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw DNS configuration or zone file content."},
                "filename": {"type": "string", "default": "example.zone"},
                "format": {
                    "type": "string",
                    "enum": ["auto", "zone", "bind_conf", "terraform", "json"],
                    "default": "auto",
                },
            },
            "required": ["content"],
        },
    },
    {
        "name": "list_dns_rules",
        "description": "List all 24 deterministic DNS, DNSSEC, email-auth, and BIND security rules.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _serialize_findings(findings: Any) -> List[Dict[str, Any]]:
    return [
        {
            "rule_id": f.rule_id,
            "severity": f.severity,
            "category": f.category,
            "file": f.file,
            "line": f.line,
            "message": f.message,
            "evidence": f.evidence,
            "remediation": f.remediation,
            "fingerprint": f.fingerprint,
        }
        for f in findings
    ]


def handle_request(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-dns-audit", "version": __version__},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}

    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        try:
            if name == "list_dns_rules":
                data = [
                    {
                        "id": r.id,
                        "severity": r.severity,
                        "category": r.category,
                        "cwe": r.cwe,
                        "title": r.title,
                        "description": r.description,
                        "remediation": r.remediation,
                    }
                    for r in RULES_LIST
                ]
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(data, indent=2)}]},
                }

            if name == "audit_dns_path":
                res = audit_paths([str(args["path"])], fmt=str(args.get("format", "auto")))
                out = {
                    "files_scanned": res["files_scanned"],
                    "summary": count_severities(res["findings"]),
                    "findings": _serialize_findings(res["findings"]),
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]},
                }

            if name == "audit_dns_content":
                findings = audit_text(
                    str(args["content"]),
                    file_path=str(args.get("filename", "example.zone")),
                    fmt=str(args.get("format", "auto")),
                )
                out = {
                    "summary": count_severities(findings),
                    "findings": _serialize_findings(findings),
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]},
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


def main() -> int:
    return serve_stdio()
