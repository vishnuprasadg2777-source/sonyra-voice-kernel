"""
SONYRA MCP / JSON-RPC 2.0 Verification Server (sonyra_mcp_server.py)
Exposes the exact same 5-Gate Deterministic Kernel to autonomous AI agents over stdio JSON-RPC.
"""

import json
import sys
from policy_loader import load_and_validate_policy
from sonyra_2pc_fabric import Sonyra2PCFabric
from sonyra_kernel import compile_transaction_ast, verify_transaction_ast


def handle_rpc(request: dict, policy: dict, fabric: Sonyra2PCFabric) -> dict:
    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params", {})

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {"name": "verify_action", "description": "Compile and verify a proposed action through SONYRA 5-Gate Kernel"},
                    {"name": "get_policy_summary", "description": "Return active SONYRA policy version and hash"},
                ]
            },
        }
    if method == "tools/call" and params.get("name") == "verify_action":
        args = params.get("arguments", {})
        ast_data = compile_transaction_ast(
            transcript=args.get("instruction", ""),
            industry_profile=args.get("industry_profile", "ai_agent_ops"),
            policy=policy,
        )
        ver = verify_transaction_ast(ast_data, policy, fabric)
        return {"jsonrpc": "2.0", "id": req_id, "result": {"ast": ast_data, "verification": ver}}

    if method == "tools/call" and params.get("name") == "get_policy_summary":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"policy_version": policy["policy_version"], "policy_hash": fabric.policy_hash},
        }

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def main():
    policy, policy_hash = load_and_validate_policy()
    fabric = Sonyra2PCFabric(policy_hash)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = handle_rpc(req, policy, fabric)
        except Exception as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": str(exc)}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
