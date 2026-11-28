"""
SONYRA Two-Phase Commit & Cryptographic Audit Fabric (sonyra_2pc_fabric.py)
- SHA-256 hash-chained audit ledger (prev_hash -> curr_hash)
- Selective-disclosure proof hashes
- Per-turn ephemeral state purge (.sonyra_state.json)
- Atomic 2PC commit & rollback
- Multi-rail emitters: SAP ORDERS05, TallyPrime XML, ISO 20022 pain.001, DevOps JSON
"""

import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

STATE_FILE = os.path.join(os.path.dirname(__file__), ".sonyra_state.json")
GENESIS_HASH = "0" * 64


class Sonyra2PCFabric:
    def __init__(self, policy_hash: str):
        self.policy_hash = policy_hash
        self.audit_chain: List[Dict[str, Any]] = []
        self.pending_plans: Dict[str, Dict[str, Any]] = {}
        self.seen_nonces: Dict[str, float] = {}

    def _now_iso(self) -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def purge_ephemeral_state(self) -> None:
        """Clears per-turn temporary state file to prevent cross-session leakage."""
        if os.path.exists(STATE_FILE):
            try:
                os.remove(STATE_FILE)
            except OSError:
                pass

    def write_ephemeral_state(self, ast_payload: Dict[str, Any]) -> None:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump({"ts": self._now_iso(), "request_id": ast_payload.get("request_id")}, f)

    def register_pending(self, ast_data: Dict[str, Any], verification: Dict[str, Any]) -> str:
        plan_id = ast_data["request_id"]
        self.pending_plans[plan_id] = {
            "ast": ast_data,
            "verification": verification,
            "created_at": time.time(),
        }
        return plan_id

    def check_and_record_replay(self, nonce: str, window_seconds: int = 300) -> bool:
        now = time.time()
        # Prune expired nonces
        expired = [k for k, ts in self.seen_nonces.items() if now - ts > window_seconds]
        for k in expired:
            del self.seen_nonces[k]
        return nonce in self.seen_nonces

    def append_audit(
        self,
        event_type: str,
        ast_data: Dict[str, Any],
        status: str,
        summary: str,
        plan: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        prev_hash = self.audit_chain[-1]["curr_hash"] if self.audit_chain else GENESIS_HASH
        receipt_id = uuid.uuid4().hex[:6].upper()
        selective_disclosure = hashlib.sha256(
            json.dumps(
                {
                    "action": ast_data.get("action"),
                    "entity_id": ast_data.get("entity_id"),
                    "status": status,
                    "policy_hash": self.policy_hash,
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()[:16]

        record_core = {
            "seq": len(self.audit_chain) + 1,
            "receipt_id": receipt_id,
            "timestamp": self._now_iso(),
            "event_type": event_type,
            "request_id": ast_data.get("request_id"),
            "industry_profile": ast_data.get("industry_profile"),
            "action": ast_data.get("action"),
            "entity_id": ast_data.get("entity_id"),
            "target": ast_data.get("target"),
            "quantity": ast_data.get("quantity"),
            "status": status,
            "summary": summary,
            "plan": plan,
            "policy_hash": self.policy_hash[:16],
            "selective_disclosure_proof": selective_disclosure,
            "prev_hash": prev_hash,
        }
        curr_hash = hashlib.sha256(
            json.dumps(record_core, sort_keys=True).encode("utf-8")
        ).hexdigest()
        record_core["curr_hash"] = curr_hash
        self.audit_chain.append(record_core)
        return record_core

    def emit_payloads(self, ast_data: Dict[str, Any], selected_plan: Dict[str, Any], receipt_id: str) -> Dict[str, str]:
        qty = selected_plan.get("execute_now_qty", ast_data.get("quantity", 0))
        queued = selected_plan.get("queued_qty", 0)
        entity = ast_data.get("entity_id", "UNKNOWN")
        target = ast_data.get("target", "UNKNOWN")
        action = ast_data.get("action", "EXECUTE")
        ts = self._now_iso()
        amount = selected_plan.get("estimated_value", qty * 1000)

        sap_orders05 = (
            f"EDI_DC40  SAPORDERS05  REC={receipt_id}  TS={ts}\n"
            f"E1EDK01   ACTION={action}  CURCY=USD  WKURS=1.0000\n"
            f"E1EDKA1   PARVW=WE  PARTN={target}\n"
            f"E1EDP01   POSEX=000010  MATNR={entity}  MENGE={qty}  QUEUED={queued}\n"
            f"E1EDS01   SUMID=002  SUMME={amount:.2f}  STATUS=VERIFIED_2PC"
        )

        tally_xml = (
            f"<ENVELOPE>\n"
            f"  <HEADER><TALLYREQUEST>Import Data</TALLYREQUEST></HEADER>\n"
            f"  <BODY><IMPORTDATA><REQUESTDESC><REPORTNAME>Vouchers</REPORTNAME></REQUESTDESC>\n"
            f"  <REQUESTDATA><TALLYMESSAGE>\n"
            f"    <VOUCHER VCHTYPE=\"Sales Order\" ACTION=\"Create\" RECEIPT=\"{receipt_id}\">\n"
            f"      <DATE>{ts[:10].replace('-', '')}</DATE>\n"
            f"      <PARTYLEDGERNAME>{target}</PARTYLEDGERNAME>\n"
            f"      <STOCKITEMNAME>{entity}</STOCKITEMNAME>\n"
            f"      <ACTUALQTY>{qty}</ACTUALQTY>\n"
            f"      <AMOUNT>{amount:.2f}</AMOUNT>\n"
            f"    </VOUCHER>\n"
            f"  </TALLYMESSAGE></REQUESTDATA></IMPORTDATA></BODY>\n"
            f"</ENVELOPE>"
        )

        iso20022 = (
            f"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            f"<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.001.001.09\">\n"
            f"  <CstmrCdtTrfInitn>\n"
            f"    <GrpHdr><MsgId>SONYRA-{receipt_id}</MsgId><CreDtTm>{ts}</CreDtTm><NbOfTxs>1</NbOfTxs></GrpHdr>\n"
            f"    <PmtInf>\n"
            f"      <PmtInfId>PMT-{receipt_id}</PmtInfId>\n"
            f"      <CdtTrfTxInf><Amt><InstdAmt Ccy=\"USD\">{amount:.2f}</InstdAmt></Amt>\n"
            f"      <Cdtr><Nm>{target}</Nm></Cdtr><RmtInf><Ustrd>{action} {entity} QTY={qty}</Ustrd></RmtInf></CdtTrfTxInf>\n"
            f"    </PmtInf>\n"
            f"  </CstmrCdtTrfInitn>\n"
            f"</Document>"
        )

        devops_json = json.dumps(
            {
                "protocol": "SONYRA-2PC-EXEC/v1",
                "receipt_id": receipt_id,
                "timestamp": ts,
                "idempotency_key": ast_data.get("nonce"),
                "industry_profile": ast_data.get("industry_profile"),
                "action": action,
                "service_or_entity": entity,
                "target_env_or_hub": target,
                "execute_now_qty": qty,
                "queued_qty": queued,
                "plan_type": selected_plan.get("type", "DIRECT"),
                "rollback_supported": True,
            },
            indent=2,
        )

        return {
            "sap_orders05": sap_orders05,
            "tally_xml": tally_xml,
            "iso20022_pain001": iso20022,
            "devops_json": devops_json,
        }

    def commit_plan(self, request_id: str) -> Dict[str, Any]:
        if request_id not in self.pending_plans:
            raise ValueError(f"No pending verified plan found for request_id={request_id}")

        entry = self.pending_plans.pop(request_id)
        ast_data = entry["ast"]
        verification = entry["verification"]
        selected_plan = verification["selected_plan"]

        # Record nonce to prevent replay
        self.seen_nonces[ast_data["nonce"]] = time.time()
        self.purge_ephemeral_state()

        audit_entry = self.append_audit(
            event_type="COMMIT_2PC",
            ast_data=ast_data,
            status="VERIFIED_AND_SEALED",
            summary=f"2PC committed ({selected_plan.get('type', 'DIRECT')}) across multi-rail emitters.",
            plan=selected_plan,
        )
        payloads = self.emit_payloads(ast_data, selected_plan, audit_entry["receipt_id"])
        audit_entry["payloads"] = payloads
        return audit_entry

    def rollback_receipt(self, receipt_id: str) -> Dict[str, Any]:
        target_entry = None
        for item in reversed(self.audit_chain):
            if item["receipt_id"] == receipt_id and item["status"] == "VERIFIED_AND_SEALED":
                target_entry = item
                break

        if not target_entry:
            raise ValueError(f"Committed receipt '{receipt_id}' not found or already rolled back.")

        target_entry["rolled_back"] = True
        rollback_ast = {
            "request_id": f"rb_{receipt_id}",
            "industry_profile": target_entry["industry_profile"],
            "action": f"ROLLBACK_{target_entry['action']}",
            "entity_id": target_entry["entity_id"],
            "target": target_entry["target"],
            "quantity": target_entry["quantity"],
        }
        return self.append_audit(
            event_type="ROLLBACK_2PC",
            ast_data=rollback_ast,
            status="ROLLED_BACK",
            summary=f"Atomic 2PC rollback executed for Receipt #{receipt_id}.",
            plan={"rolled_back_receipt": receipt_id},
        )
