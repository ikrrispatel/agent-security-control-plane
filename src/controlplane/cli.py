"""Command-line interface for the control plane."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .api import ControlPlaneHTTPServer
from .enforcement import EnforcementBoundary, LocalToolProvider
from .graph import PermissionGraph
from .mcp import MCPGateway
from .models import ToolRequest
from .policy import Capability, Policy, PolicyEngine
from .scanner import scan_path
from .store import AuditStore


def _print(payload: Any, as_json: bool = True) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True, default=str))
    else:
        print(payload)


def _runtime(
    policy_path: str, db_path: str, workspace: str
) -> tuple[PolicyEngine, AuditStore, EnforcementBoundary]:
    store = AuditStore(db_path)
    source_policy = Policy.from_file(policy_path)
    stored = store.load_active_policy()
    if stored is not None and stored.version == source_policy.version:
        capabilities = tuple(Capability.from_dict(item) for item in store.list_capabilities())
        policy = Policy(
            source_policy.version,
            source_policy.default,
            source_policy.rules,
            capabilities,
            source_policy.metadata,
        )
    else:
        policy = source_policy
        store.save_policy(policy)
    engine = PolicyEngine(policy)
    boundary = EnforcementBoundary(
        engine,
        store,
        {
            name: LocalToolProvider(workspace)
            for name in ("echo", "read_file", "list_files", "untrusted_echo")
        },
    )
    return engine, store, boundary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ascp", description="Agent Security Control Plane")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="scan agent/MCP configuration")
    scan.add_argument("target")
    scan.add_argument("--json", action="store_true", dest="json_output")

    graph = commands.add_parser("graph", help="analyze a permission graph document")
    graph.add_argument("document")
    graph.add_argument("--json", action="store_true", dest="json_output")

    for name in ("authorize", "enforce"):
        command = commands.add_parser(name, help=f"{name} a typed tool request")
        command.add_argument("--policy", required=True)
        command.add_argument("--request", required=True, help="JSON request file")
        command.add_argument("--db", default=":memory:")
        command.add_argument("--workspace", default=".")

    verify = commands.add_parser("audit-verify", help="verify a SQLite audit hash chain")
    verify.add_argument("--db", required=True)

    serve = commands.add_parser("serve", help="start the local HTTP API")
    serve.add_argument("--policy", required=True)
    serve.add_argument("--db", default="ascp.sqlite3")
    serve.add_argument("--workspace", default=".")
    serve.add_argument("--scanner-root", default=".")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--agent-id", required=True, help="identity bound to this local adapter")

    mcp = commands.add_parser("mcp", help="run the JSON-RPC MCP gateway on stdio")
    mcp.add_argument("--policy", required=True)
    mcp.add_argument("--db", default="ascp.sqlite3")
    mcp.add_argument("--workspace", default=".")
    mcp.add_argument("--agent-id", required=True, help="identity bound to this local adapter")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        _print(scan_path(args.target).to_dict(), args.json_output)
        return 0
    if args.command == "graph":
        document = json.loads(Path(args.document).read_text(encoding="utf-8"))
        _print(PermissionGraph.from_document(document).to_dict(), args.json_output)
        return 0
    if args.command in {"authorize", "enforce"}:
        request = ToolRequest.from_dict(json.loads(Path(args.request).read_text(encoding="utf-8")))
        engine, store, boundary = _runtime(args.policy, args.db, args.workspace)
        try:
            result = (
                engine.authorize(request)
                if args.command == "authorize"
                else boundary.execute(request)
            )
            _print(result.to_dict())
        finally:
            boundary.close()
            store.close()
        return 0
    if args.command == "audit-verify":
        store = AuditStore(args.db)
        try:
            result = store.verify_chain()
            _print(result)
            return 0 if result["valid"] else 1
        finally:
            store.close()
    if args.command in {"serve", "mcp"}:
        _, store, boundary = _runtime(args.policy, args.db, args.workspace)
        if args.command == "mcp":
            gateway = MCPGateway(boundary, args.agent_id)
            try:
                for line in sys.stdin:
                    if line.strip():
                        print(gateway.handle_line(line), flush=True)
            finally:
                boundary.close()
                store.close()
            return 0
        server = ControlPlaneHTTPServer(
            (args.host, args.port), boundary, store, args.scanner_root, args.agent_id
        )
        print(json.dumps({"listening": f"http://{args.host}:{args.port}"}), flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            return 0
        finally:
            server.server_close()
            boundary.close()
            store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
