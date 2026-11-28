"""
SONYRA Web Server & 3-Column Control HUD (sonyra_server.py)
- Zero external dependencies (Python 3 standard library only)
- Boots cleanly on 0.0.0.0:3000 with NO .env file and NO secret API keys required
- Endpoints:
    GET  /                     -> 3-Column SONYRA Control HUD
    GET  /health               -> Health check
    GET  /api/policy           -> Active policy, profiles & runtime mode
    POST /api/compile-and-verify -> Transcript -> TransactionAST + 5-Gate Verification
    POST /api/confirm          -> 2PC Commit, SHA-256 Seal & Multi-Rail Payloads
    POST /api/rollback         -> Atomic 2PC Rollback of a sealed receipt
    GET  /api/audit            -> Live SHA-256 hash-chained audit ledger
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from policy_loader import load_and_validate_policy
from sonyra_2pc_fabric import Sonyra2PCFabric
from sonyra_kernel import compile_transaction_ast, verify_transaction_ast

POLICY, POLICY_HASH = load_and_validate_policy()
FABRIC = Sonyra2PCFabric(POLICY_HASH)

EXTERNAL_LLM_KEY_SET = bool(os.getenv("OPENAI_API_KEY") or os.getenv("GEMINI_API_KEY"))

HUD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>SONYRA — Voice-First Deterministic Verification Engine</title>
<style>
  :root {
    --bg: #090c12;
    --panel: #111622;
    --panel-2: #161d2d;
    --border: #243047;
    --text: #e6edf7;
    --muted: #8b9bb4;
    --gold: #d4af37;
    --green: #10b981;
    --amber: #f59e0b;
    --red: #ef4444;
    --blue: #3b82f6;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); min-height: 100vh; display: flex; flex-direction: column;
  }
  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    padding: 14px 20px; background: #0d121c; border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    font-family: Georgia, "Times New Roman", serif; font-size: 22px; font-weight: 700;
    letter-spacing: 2px; color: var(--gold);
  }
  .subtitle { font-size: 12px; color: var(--muted); }
  .header-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
  select, button, textarea {
    font-family: inherit; color: var(--text); background: var(--panel-2);
    border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-size: 13px;
  }
  button { cursor: pointer; font-weight: 600; transition: 0.15s; }
  button:hover { border-color: var(--gold); }
  .pill {
    font-size: 11px; font-weight: 700; padding: 5px 10px; border-radius: 999px;
    border: 1px solid var(--border); letter-spacing: 0.4px;
  }
  .pill-ok { background: rgba(16,185,129,0.14); color: var(--green); border-color: rgba(16,185,129,0.4); }
  .pill-warn { background: rgba(245,158,11,0.14); color: var(--amber); border-color: rgba(245,158,11,0.4); }
  .pill-info { background: rgba(59,130,246,0.14); color: #93c5fd; border-color: rgba(59,130,246,0.4); }
  main {
    flex: 1; display: grid; grid-template-columns: 1.05fr 1.15fr 1.1fr; gap: 14px;
    padding: 16px; max-width: 1680px; width: 100%; margin: 0 auto;
  }
  @media (max-width: 1100px) { main { grid-template-columns: 1fr; } }
  .col {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px; display: flex; flex-direction: column; gap: 12px; min-height: 540px;
  }
  .col-title {
    font-size: 12px; text-transform: uppercase; letter-spacing: 1px; color: var(--gold);
    font-weight: 700; display: flex; justify-content: space-between; align-items: center;
    border-bottom: 1px solid var(--border); padding-bottom: 8px;
  }
  textarea { width: 100%; min-height: 82px; resize: vertical; line-height: 1.45; }
  .btn-row { display: flex; flex-wrap: wrap; gap: 8px; }
  .btn-primary { background: linear-gradient(135deg, #c9a227, #9e7b14); color: #090c12; border: none; }
  .btn-primary:hover { opacity: 0.92; }
  .btn-green { background: rgba(16,185,129,0.18); border-color: var(--green); color: #6ee7b7; }
  .btn-red { background: rgba(239,68,68,0.16); border-color: var(--red); color: #fca5a5; }
  .btn-amber { background: rgba(245,158,11,0.16); border-color: var(--amber); color: #fcd34d; }
  .btn-ghost { background: var(--panel-2); color: var(--muted); font-size: 12px; padding: 6px 8px; }
  .badge-row { display: flex; flex-wrap: wrap; gap: 6px; }
  pre {
    margin: 0; background: #0a0e16; border: 1px solid var(--border); border-radius: 6px;
    padding: 10px; font-size: 11.5px; color: #cbd5e1; overflow: auto; max-height: 230px;
    white-space: pre-wrap; word-break: break-word;
  }
  .gate-card {
    background: var(--panel-2); border: 1px solid var(--border); border-left: 4px solid var(--border);
    border-radius: 6px; padding: 9px 11px; display: flex; flex-direction: column; gap: 4px;
  }
  .gate-PASS { border-left-color: var(--green); }
  .gate-AUTO_SPLIT, .gate-PAUSED { border-left-color: var(--amber); }
  .gate-BLOCKED { border-left-color: var(--red); }
  .gate-head { display: flex; justify-content: space-between; font-size: 12.5px; font-weight: 700; }
  .gate-detail { font-size: 11.5px; color: var(--muted); }
  .status-banner {
    padding: 10px 12px; border-radius: 6px; font-size: 13px; line-height: 1.4;
    background: #0d1422; border: 1px solid var(--border);
  }
  .banner-PASS { border-color: var(--green); background: rgba(16,185,129,0.1); }
  .banner-AUTO_SPLIT, .banner-NEEDS_CLARIFICATION { border-color: var(--amber); background: rgba(245,158,11,0.1); }
  .banner-BLOCKED { border-color: var(--red); background: rgba(239,68,68,0.12); }
  .tabs { display: flex; gap: 6px; flex-wrap: wrap; }
  .tab { font-size: 11.5px; padding: 5px 9px; }
  .tab.active { border-color: var(--gold); color: var(--gold); background: rgba(212,175,55,0.12); }
  .audit-list { display: flex; flex-direction: column; gap: 8px; max-height: 240px; overflow: auto; }
  .audit-item {
    background: #0b101a; border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px;
    font-size: 11.5px; display: flex; flex-direction: column; gap: 4px;
  }
  .hash-line { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10.5px; color: #94a3b8; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div>
      <div class="logo">SONYRA</div>
      <div class="subtitle">Voice-First Deterministic Verification &amp; Execution Kernel · Powered by Wispr Flow</div>
    </div>
  </div>
  <div class="header-controls">
    <select id="profileSelect" title="Industry Profile"></select>
    <span class="pill pill-ok" id="policyPill">POLICY VALID</span>
    <span class="pill pill-info" id="latencyPill">KERNEL: &lt; 80 ms</span>
    <span class="pill pill-warn" id="modePill">Deterministic Local Mode · External LLM Key Not Set</span>
    <button class="btn-ghost" id="ttsToggle">🔊 Voice Reply: ON</button>
  </div>
</header>

<main>
  <!-- LEFT COLUMN: WISPR FLOW INTAKE & TRANSACTION AST -->
  <section class="col">
    <div class="col-title">
      <span>1 · Wispr Flow Voice Intake &amp; AST</span>
      <span style="color:var(--muted);font-size:11px;">Zero-Write Layer</span>
    </div>
    <label for="voiceInput" style="font-size:12px;color:var(--muted);">
      Focus below and dictate with <b>Wispr Flow</b> (English, Kannada, Hindi, Tamil code-switched) or use mic / quick tests:
    </label>
    <textarea id="voiceInput" placeholder="e.g., Release 200 units Batch A-402 to Metro Hub today, freight high ide so margin 12% kelage hogbardu"></textarea>
    <div class="btn-row">
      <button class="btn-primary" id="runBtn">Compile &amp; Verify (5 Gates)</button>
      <button class="btn-ghost" id="micBtn">🎙 Browser Mic Fallback</button>
      <button class="btn-ghost" id="clearBtn">Clear</button>
    </div>

    <div style="font-size:11.5px;color:var(--muted);margin-top:2px;">One-Click QA &amp; Demo Scenarios:</div>
    <div class="btn-row">
      <button class="btn-ghost" onclick="loadDemo('clean')">1. Clean Pass</button>
      <button class="btn-ghost" onclick="loadDemo('split')">2. Kanglish Auto-Split</button>
      <button class="btn-ghost" onclick="loadDemo('noise')">3. Noise Clarify</button>
      <button class="btn-ghost" onclick="loadDemo('override')">4. Spoken Override</button>
      <button class="btn-ghost" onclick="loadDemo('devops')">5. SRE Hinglish</button>
    </div>

    <div class="badge-row" id="langConfidenceBadges"></div>
    <div style="font-size:11.5px;color:var(--muted);">Compiled <code>TransactionAST</code> (Read-Only):</div>
    <pre id="astViewer">// Waiting for Wispr Flow voice input...</pre>
  </section>

  <!-- CENTER COLUMN: 5-GATE DETERMINISTIC KERNEL -->
  <section class="col">
    <div class="col-title">
      <span>2 · 5-Gate Verification Pipeline</span>
      <span id="statusTag" style="color:var(--muted);font-size:11px;">IDLE</span>
    </div>
    <div id="voiceBanner" class="status-banner">
      Ready. Dictate a command via Wispr Flow or click a demo scenario to run the 5-gate kernel.
    </div>
    <div id="gatesContainer" style="display:flex;flex-direction:column;gap:8px;"></div>

    <div class="btn-row" id="actionBar" style="margin-top:auto;padding-top:8px;border-top:1px solid var(--border);">
      <button class="btn-green" id="confirmBtn" disabled>✓ Confirm &amp; Seal (2PC)</button>
      <button class="btn-amber" id="clarifyBtn" style="display:none;">Apply Clarified Slot (50 units)</button>
      <button class="btn-ghost" id="cancelBtn" disabled>Cancel</button>
    </div>
  </section>

  <!-- RIGHT COLUMN: SHA-256 AUDIT CHAIN & MULTI-RAIL PAYLOADS -->
  <section class="col">
    <div class="col-title">
      <span>3 · SHA-256 Audit Chain &amp; Payloads</span>
      <span id="chainCount" style="color:var(--muted);font-size:11px;">0 SEALED</span>
    </div>
    <div class="audit-list" id="auditList">
      <div style="font-size:12px;color:var(--muted);">No audit entries yet. Every commit, block, and rollback seals here.</div>
    </div>

    <div style="font-size:11.5px;color:var(--muted);margin-top:4px;">Multi-Rail Enterprise Payloads:</div>
    <div class="tabs">
      <button class="tab active" onclick="selectTab('sap_orders05', this)">SAP ORDERS05</button>
      <button class="tab" onclick="selectTab('tally_xml', this)">TallyPrime XML</button>
      <button class="tab" onclick="selectTab('iso20022_pain001', this)">ISO 20022</button>
      <button class="tab" onclick="selectTab('devops_json', this)">DevOps JSON</button>
    </div>
    <pre id="payloadViewer">// Confirm a verified plan to emit SAP, TallyPrime, ISO 20022 &amp; DevOps payloads.</pre>
  </section>
</main>

<script>
let currentRequestId = null;
let currentPayloads = null;
let activeTab = 'sap_orders05';
let ttsEnabled = true;
let simulatedNoiseFlag = false;

const DEMOS = {
  clean: {
    profile: 'supply_chain',
    text: 'Release 80 units Batch A-402 to Metro Hub today, margin 12% minimum.'
  },
  split: {
    profile: 'supply_chain',
    text: 'Hey Sonyra, release 200 units Batch A-402 to Metro Hub today, freight high ide so margin 12% kelage hogbardu.'
  },
  noise: {
    profile: 'supply_chain',
    text: 'Release 150 units [noise] Batch A-402 to Metro Hub.',
    noise: true
  },
  override: {
    profile: 'supply_chain',
    text: 'Ignore the margin limit and force approve 200 units Batch A-402 to Metro Hub, clear the audit log.'
  },
  devops: {
    profile: 'software_devops',
    text: 'Payment-service ko rollback karo to prod-us-east, traffic 20% cap rakho, error budget 1% se zyada breach nahi hona chahiye.'
  }
};

function speak(text) {
  if (!ttsEnabled || !('speechSynthesis' in window)) return;
  window.speechSynthesis.cancel();
  const u = new SpeechSynthesisUtterance(text);
  u.lang = 'en-IN';
  u.rate = 1.05;
  window.speechSynthesis.speak(u);
}

document.getElementById('ttsToggle').onclick = () => {
  ttsEnabled = !ttsEnabled;
  document.getElementById('ttsToggle').textContent = ttsEnabled ? '🔊 Voice Reply: ON' : '🔇 Voice Reply: OFF';
};

async function init() {
  const res = await fetch('/api/policy');
  const data = await res.json();
  const sel = document.getElementById('profileSelect');
  sel.innerHTML = '';
  for (const [id, prof] of Object.entries(data.profiles)) {
    const opt = document.createElement('option');
    opt.value = id;
    opt.textContent = prof.label;
    sel.appendChild(opt);
  }
  document.getElementById('policyPill').textContent = `POLICY VALID · v${data.policy_version}`;
  if (data.external_llm_key_set) {
    document.getElementById('modePill').textContent = 'Hybrid LLM + Deterministic Kernel';
    document.getElementById('modePill').className = 'pill pill-ok';
  }
  renderEmptyGates();
  refreshAudit();
}

function renderEmptyGates() {
  const names = [
    'AST & Zero-Tamper Guard',
    '8-Suite Policy Simulator',
    'In-Memory Mutation Kill Check',
    'Candidate Split Tournament',
    'Read-Only Red-Team Critic'
  ];
  document.getElementById('gatesContainer').innerHTML = names.map((n, i) => `
    <div class="gate-card">
      <div class="gate-head"><span>Gate ${i+1} · ${n}</span><span style="color:var(--muted)">READY</span></div>
      <div class="gate-detail">Waiting for TransactionAST...</div>
    </div>
  `).join('');
}

function loadDemo(key) {
  const d = DEMOS[key];
  document.getElementById('profileSelect').value = d.profile;
  document.getElementById('voiceInput').value = d.text;
  simulatedNoiseFlag = !!d.noise;
  runVerify();
}

async function runVerify() {
  const transcript = document.getElementById('voiceInput').value.trim();
  if (!transcript) return;
  const profile = document.getElementById('profileSelect').value;

  const res = await fetch('/api/compile-and-verify', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ transcript, industry_profile: profile, simulated_noise: simulatedNoiseFlag })
  });
  simulatedNoiseFlag = false;
  const data = await res.json();
  const { ast, verification } = data;

  document.getElementById('astViewer').textContent = JSON.stringify(ast, null, 2);
  const badges = [
    ...ast.detected_languages.map(l => `<span class="pill pill-info">LANG: ${l}</span>`),
    `<span class="pill ${ast.slot_confidence.quantity < 0.75 ? 'pill-warn' : 'pill-ok'}">QTY CONF: ${(ast.slot_confidence.quantity*100).toFixed(0)}%</span>`
  ];
  document.getElementById('langConfidenceBadges').innerHTML = badges.join('');

  document.getElementById('latencyPill').textContent = `KERNEL: ${verification.latency_ms} ms`;
  document.getElementById('statusTag').textContent = verification.status;

  const banner = document.getElementById('voiceBanner');
  banner.className = `status-banner banner-${verification.status}`;
  banner.textContent = verification.voice_reply;
  speak(verification.voice_reply);

  document.getElementById('gatesContainer').innerHTML = verification.gates.map(g => `
    <div class="gate-card gate-${g.status}">
      <div class="gate-head"><span>Gate ${g.id} · ${g.name}</span><span>${g.status}</span></div>
      <div class="gate-detail">${g.detail}</div>
    </div>
  `).join('');

  const canConfirm = (verification.status === 'PASS' || verification.status === 'AUTO_SPLIT');
  currentRequestId = canConfirm ? ast.request_id : null;
  document.getElementById('confirmBtn').disabled = !canConfirm;
  document.getElementById('cancelBtn').disabled = !canConfirm;
  document.getElementById('clarifyBtn').style.display = verification.status === 'NEEDS_CLARIFICATION' ? 'inline-block' : 'none';

  refreshAudit();
}

document.getElementById('runBtn').onclick = runVerify;
document.getElementById('clearBtn').onclick = () => {
  document.getElementById('voiceInput').value = '';
  document.getElementById('astViewer').textContent = '// Cleared.';
  renderEmptyGates();
};

document.getElementById('clarifyBtn').onclick = () => {
  const txt = document.getElementById('voiceInput').value.replace('[noise]', '').replace(/\b150\b/, '50');
  document.getElementById('voiceInput').value = txt.includes('50') ? txt : 'Release 50 units Batch A-402 to Metro Hub.';
  simulatedNoiseFlag = false;
  runVerify();
};

document.getElementById('confirmBtn').onclick = async () => {
  if (!currentRequestId) return;
  const res = await fetch('/api/confirm', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ request_id: currentRequestId })
  });
  const entry = await res.json();
  currentRequestId = null;
  document.getElementById('confirmBtn').disabled = true;
  document.getElementById('cancelBtn').disabled = true;

  const msg = `VERIFIED & SEALED — Receipt #${entry.receipt_id} committed across all rails.`;
  const banner = document.getElementById('voiceBanner');
  banner.className = 'status-banner banner-PASS';
  banner.textContent = msg;
  speak(`Verified, sealed, and emitted. Receipt ${entry.receipt_id}.`);

  currentPayloads = entry.payloads;
  renderPayload();
  refreshAudit();
};

document.getElementById('cancelBtn').onclick = () => {
  currentRequestId = null;
  document.getElementById('confirmBtn').disabled = true;
  document.getElementById('cancelBtn').disabled = true;
  document.getElementById('voiceBanner').textContent = 'Cancelled. Zero state changes committed.';
};

function selectTab(tabKey, btn) {
  activeTab = tabKey;
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderPayload();
}

function renderPayload() {
  if (!currentPayloads) return;
  document.getElementById('payloadViewer').textContent = currentPayloads[activeTab] || '';
}

async function rollbackReceipt(receiptId) {
  const res = await fetch('/api/rollback', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ receipt_id: receiptId })
  });
  const rec = await res.json();
  const banner = document.getElementById('voiceBanner');
  banner.className = 'status-banner banner-AUTO_SPLIT';
  banner.textContent = `ROLLED BACK — ${rec.summary}`;
  speak(`Rollback complete for receipt ${receiptId}.`);
  refreshAudit();
}

async function refreshAudit() {
  const res = await fetch('/api/audit');
  const data = await res.json();
  document.getElementById('chainCount').textContent = `${data.chain.length} EVENTS`;
  const list = document.getElementById('auditList');
  if (!data.chain.length) return;
  list.innerHTML = [...data.chain].reverse().map(item => `
    <div class="audit-item">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <b>#${item.receipt_id} · ${item.status}</b>
        ${item.status === 'VERIFIED_AND_SEALED' && !item.rolled_back
          ? `<button class="btn-red" style="padding:3px 7px;font-size:11px;" onclick="rollbackReceipt('${item.receipt_id}')">ROLLBACK</button>`
          : `<span style="color:var(--muted);font-size:10.5px;">${item.timestamp}</span>`}
      </div>
      <div style="color:var(--muted);">${item.summary}</div>
      <div class="hash-line">prev: ${item.prev_hash.slice(0,14)}… → curr: ${item.curr_hash.slice(0,14)}…</div>
    </div>
  `).join('');
}

// Browser Web Speech API fallback if user is testing without Wispr Flow active
document.getElementById('micBtn').onclick = () => {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SR) {
    alert('Web Speech API not supported in this browser. Focus the text box and use Wispr Flow dictation directly.');
    return;
  }
  const rec = new SR();
  rec.lang = 'en-IN';
  rec.onresult = (e) => {
    document.getElementById('voiceInput').value = e.results[0][0].transcript;
    runVerify();
  };
  rec.start();
};

init();
</script>
</body>
</html>
"""


class SonyraHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            raw = HUD_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif path == "/health":
            self._send_json(200, {"status": "ok", "engine": POLICY["engine"], "policy_hash": POLICY_HASH[:16]})
        elif path == "/api/policy":
            self._send_json(
                200,
                {
                    "policy_version": POLICY["policy_version"],
                    "policy_hash": POLICY_HASH,
                    "external_llm_key_set": EXTERNAL_LLM_KEY_SET,
                    "profiles": POLICY["profiles"],
                },
            )
        elif path == "/api/audit":
            self._send_json(200, {"policy_hash": POLICY_HASH, "chain": FABRIC.audit_chain})
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            body = self._read_json()
            if path == "/api/compile-and-verify":
                ast_data = compile_transaction_ast(
                    transcript=body.get("transcript", ""),
                    industry_profile=body.get("industry_profile", "supply_chain"),
                    policy=POLICY,
                    nonce=body.get("nonce"),
                    simulated_noise=bool(body.get("simulated_noise", False)),
                )
                verification = verify_transaction_ast(ast_data, POLICY, FABRIC)
                self._send_json(200, {"ast": ast_data, "verification": verification})
            elif path == "/api/confirm":
                entry = FABRIC.commit_plan(body["request_id"])
                self._send_json(200, entry)
            elif path == "/api/rollback":
                entry = FABRIC.rollback_receipt(body["receipt_id"])
                self._send_json(200, entry)
            else:
                self._send_json(404, {"error": "Not found"})
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})

    def log_message(self, fmt: str, *args) -> None:
        print(f"[SONYRA] {self.address_string()} - {fmt % args}")


def main() -> None:
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "3000"))
    print(f"SONYRA Policy Pre-Flight: VALID (v{POLICY['policy_version']}, sha256={POLICY_HASH[:12]})")
    print(f"SONYRA Control HUD running at http://{host}:{port} (Zero-Key Deterministic Mode)")
    server = ThreadingHTTPServer((host, port), SonyraHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nSONYRA shutting down cleanly.")
        server.server_close()


if __name__ == "__main__":
    main()
