# SONYRA — Voice-First Deterministic Verification & Execution Engine

**SONYRA** is a cross-industry, zero-write voice execution engine powered by **Wispr Flow**. It compiles natural, multilingual speech (English, Kannada, Hindi, Tamil code-switching) into a typed `TransactionAST`, verifies every rule through a **5-gate deterministic kernel in `< 80 ms`**, seals every decision into a **SHA-256 hash-chained audit ledger**, and emits rollback-ready enterprise payloads (**SAP `ORDERS05`**, **TallyPrime XML**, **ISO 20022 `pain.001`**, and **DevOps JSON**).

## Quick Start (One Command — Zero Secret Keys Required)

```bash
docker compose up --build
```

Then open **`http://localhost:3000`** in your browser.  
No `.env` file and no external API keys are required—SONYRA boots directly into its zero-dependency deterministic local engine.

### Or Run Directly with Python 3.10+ (No `pip install` Needed)

```bash
python3 sonyra_server.py
```

### Run the 5-Test Acceptance Suite

```bash
python3 eval/eval_sonyra_voice.py
```

## Architecture

- `policy_loader.py` & `policies/active_policy.json`: Startup pre-flight policy validator with SHA-256 policy pinning across 5 industry profiles (`Supply Chain`, `Software/DevOps`, `AI Agent Ops`, `Finance/Treasury`, `Healthcare`).
- `sonyra_kernel.py`: Zero-write multilingual `TransactionAST` compiler + 5-Gate Deterministic Verification Kernel (`ast.parse` & zero-tamper guard, 8-suite simulator, in-memory mutation kill check, Gate 4 auto-split tournament, Gate 5 read-only red-team critic).
- `sonyra_2pc_fabric.py`: SHA-256 hash-chained audit ledger, per-turn ephemeral state purge, atomic 2PC commit/rollback, and multi-rail payload emitters.
- `sonyra_mcp_server.py`: JSON-RPC 2.0 / MCP endpoint exposing the exact same 5-gate kernel to autonomous AI agents.
- `sonyra_server.py`: Zero-dependency HTTP server and 3-column high-contrast Control HUD on port `3000`.

## License

Apache-2.0
