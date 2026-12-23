// Zero-dependency, air-gapped HTML audit dossier for `boundary inspect <file> --html`.
// Strictly escapes every dynamic value and enforces a locked-down CSP meta header.

function esc(v: unknown): string {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const HAPPY_PATH = [
  'RECEIVED',
  'IDENTIFIED',
  'NORMALIZED',
  'AUTHORIZED',
  'TRANSFORMED',
  'EXECUTING',
  'OBSERVED',
  'FILTERED',
  'COMMITTING',
  'COMMITTED',
  'RECEIPTED',
] as const;

type VerdictTone = 'verified' | 'transform' | 'denied' | 'neutral';

function detectVerdict(data: unknown): { label: string; tone: VerdictTone; subtitle: string } {
  if (Array.isArray(data)) {
    return {
      label: `${data.length} receipt${data.length === 1 ? '' : 's'}`,
      tone: data.length > 0 ? 'verified' : 'neutral',
      subtitle: 'Ordered execution receipt chain',
    };
  }
  if (!data || typeof data !== 'object') {
    return { label: 'Record', tone: 'neutral', subtitle: 'Offline boundary inspection' };
  }
  const d = data as Record<string, unknown>;
  const decision = typeof d.decision === 'string' ? d.decision : '';
  const state = typeof d.state === 'string' ? d.state : '';
  if (decision === 'DENY' || (state !== '' && !HAPPY_PATH.includes(state as (typeof HAPPY_PATH)[number]))) {
    return { label: state || 'Denied', tone: 'denied', subtitle: typeof d.reason === 'string' ? d.reason : 'Blocked fail-closed at boundary' };
  }
  if (state === 'RECEIPTED' || decision === 'ALLOW' || typeof d.signature === 'string') {
    const label = state === 'RECEIPTED' ? 'Receipted' : decision === 'TRANSFORM' ? 'Transformed' : decision || 'Signed receipt';
    return { label, tone: 'verified', subtitle: typeof d.reason === 'string' ? d.reason : 'Cryptographically attested execution' };
  }
  if (decision === 'TRANSFORM') {
    return { label: 'Transformed', tone: 'transform', subtitle: typeof d.reason === 'string' ? d.reason : 'Query and response narrowed' };
  }
  if (Array.isArray(d.rules)) {
    return { label: 'Policy', tone: 'neutral', subtitle: `Version ${String(d.policy_version ?? 'unversioned')} (${d.rules.length} rules)` };
  }
  return { label: 'Artifact', tone: 'neutral', subtitle: 'Offline boundary inspection' };
}

function renderStateRail(data: Record<string, unknown>): string {
  const trace = Array.isArray(data.trace) ? (data.trace as { from?: string; to?: string }[]) : [];
  const state = typeof data.state === 'string' ? data.state : '';
  if (trace.length === 0 && !state) return '';

  const visited = new Set<string>();
  for (const step of trace) {
    if (step.from) visited.add(step.from);
    if (step.to) visited.add(step.to);
  }
  if (state) visited.add(state);
  const terminal = state || (trace.length > 0 ? String(trace[trace.length - 1].to ?? '') : '');
  const isFailure = terminal !== '' && !HAPPY_PATH.includes(terminal as (typeof HAPPY_PATH)[number]);

  const nodes = HAPPY_PATH.map((step, idx) => {
    const num = String(idx + 1).padStart(2, '0');
    const reached = visited.has(step);
    const active = step === terminal;
    const cls = active ? 'rail-node active' : reached ? 'rail-node passed' : 'rail-node pending';
    const label = step.charAt(0) + step.slice(1).toLowerCase();
    return `<li class="${cls}"><span class="rail-num">${num}</span><span class="rail-label">${esc(label)}</span></li>`;
  }).join('');

  const failureSpur = isFailure
    ? `<div class="rail-break" role="status"><span class="break-dot"></span>Terminated fail-closed in <code>${esc(terminal)}</code></div>`
    : '';

  return `<section class="band">
    <div class="band-head">
      <h2>Enforcement pipeline</h2>
      <span class="band-note">${trace.length} state transition${trace.length === 1 ? '' : 's'}</span>
    </div>
    <ol class="rail" aria-label="11-state enforcement progression">${nodes}</ol>
    ${failureSpur}
  </section>`;
}

function renderSummary(data: Record<string, unknown>): string {
  const fields: [string, string][] = [
    ['Action', 'action_id'],
    ['Principal', 'principal'],
    ['Resource', 'resource'],
    ['Operation', 'operation'],
    ['Decision', 'decision'],
    ['Effect status', 'effect_status'],
    ['Replayed', 'replayed'],
    ['Policy version', 'policy_version'],
  ];
  const receiptObj = data.receipt && typeof data.receipt === 'object' ? (data.receipt as Record<string, unknown>) : null;
  const rows: string[] = [];
  for (const [label, key] of fields) {
    const val = data[key] ?? receiptObj?.[key];
    if (val === undefined) continue;
    const text = typeof val === 'object' ? JSON.stringify(val) : String(val);
    rows.push(`<div class="fact"><dt>${esc(label)}</dt><dd>${esc(text)}</dd></div>`);
  }
  if (rows.length === 0) return '';
  return `<section class="band">
    <div class="band-head"><h2>Execution record</h2></div>
    <dl class="facts">${rows.join('')}</dl>
  </section>`;
}

function renderSqlSection(data: Record<string, unknown>): string {
  if (typeof data.effective_sql !== 'string') return '';
  return `<section class="band">
    <div class="band-head">
      <h2>AST-narrowed SQL</h2>
      <button type="button" class="action-btn" data-copy="${esc(data.effective_sql)}">Copy SQL</button>
    </div>
    <pre class="code-block sql-block"><code>${esc(data.effective_sql)}</code></pre>
  </section>`;
}

function renderFilteredRows(data: Record<string, unknown>): string {
  if (!Array.isArray(data.filtered_rows)) return '';
  const rows = data.filtered_rows as Record<string, unknown>[];
  if (rows.length === 0) {
    return `<section class="band">
      <div class="band-head"><h2>Model-visible output</h2><span class="band-note">0 rows</span></div>
      <p class="empty-note">No rows were released to the caller.</p>
    </section>`;
  }
  const cols = [...new Set(rows.flatMap((r) => (r && typeof r === 'object' ? Object.keys(r) : [])))];
  const head = cols.map((c) => `<th>${esc(c)}</th>`).join('');
  const body = rows
    .map((r) => `<tr>${cols.map((c) => `<td class="mono">${esc(typeof r[c] === 'object' ? JSON.stringify(r[c]) : r[c] ?? '')}</td>`).join('')}</tr>`)
    .join('');
  return `<section class="band">
    <div class="band-head"><h2>Model-visible output</h2><span class="band-note">${rows.length} row${rows.length === 1 ? '' : 's'}</span></div>
    <div class="table-wrap"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>
  </section>`;
}

function renderCryptoProof(data: Record<string, unknown>): string {
  const r =
    data.receipt && typeof data.receipt === 'object'
      ? (data.receipt as Record<string, unknown>)
      : typeof data.signature === 'string'
        ? data
        : null;
  if (!r) return '';

  const rawProofFields: [string, unknown][] = [
    ['Policy hash', r.policy_hash],
    ['Input hash', r.input_hash],
    ['Effective request hash', r.effective_request_hash],
    ['Output hash', r.output_hash],
    ['Previous receipt hash', r.prev_receipt_hash === null ? 'Genesis (null)' : r.prev_receipt_hash],
    ['Sequence', r.sequence],
    ['Key ID', r.kid],
    ['Approval ID', r.approval_id],
    ['Timestamp', r.timestamp],
    ['Expires at', r.expires_at],
    ['Ed25519 signature', r.signature],
  ];
  const proofFields = rawProofFields.filter(([, v]) => v !== undefined);

  if (proofFields.length === 0) return '';
  const items = proofFields
    .map(([label, val]) => {
      const s = String(val);
      return `<div class="proof-row"><dt>${esc(label)}</dt><dd class="mono">${esc(s)}</dd></div>`;
    })
    .join('');

  return `<section class="band">
    <div class="band-head">
      <h2>Cryptographic proof</h2>
      ${typeof r.signature === 'string' ? `<button type="button" class="action-btn" data-copy="${esc(r.signature)}">Copy signature</button>` : ''}
    </div>
    <dl class="proof-list">${items}</dl>
  </section>`;
}

function renderReceiptChain(items: unknown[]): string {
  const rows = items
    .filter((it): it is Record<string, unknown> => it !== null && typeof it === 'object')
    .map((r, i) => {
      const linkLabel = r.prev_receipt_hash === null ? 'Genesis' : String(r.prev_receipt_hash ?? '').slice(0, 14) + '...';
      const sig = String(r.signature ?? '').slice(0, 18) + '...';
      const tone = r.decision === 'DENY' ? 'tag denied' : r.decision === 'TRANSFORM' ? 'tag transform' : 'tag verified';
      return `<tr>
        <td class="num">${esc(r.sequence ?? i)}</td>
        <td class="mono">${esc(r.operation ?? '')}</td>
        <td>${esc(r.principal ?? '')}</td>
        <td><span class="${tone}">${esc(r.decision ?? '')}</span></td>
        <td class="mono">${esc(r.effect_status ?? '')}</td>
        <td class="mono muted">${esc(linkLabel)}</td>
        <td class="mono muted">${esc(sig)}</td>
      </tr>`;
    })
    .join('');

  return `<section class="band">
    <div class="band-head">
      <h2>Receipt hash chain</h2>
      <span class="band-note">${items.length} link${items.length === 1 ? '' : 's'}</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Seq</th><th>Operation</th><th>Principal</th><th>Decision</th><th>Effect</th><th>Prev link</th><th>Signature</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  </section>`;
}

export function renderInspectHtml(data: unknown, title = 'Agent Enforcement Boundary Report'): string {
  const isArray = Array.isArray(data);
  const rec = !isArray && data !== null && typeof data === 'object' ? (data as Record<string, unknown>) : {};
  const verdict = detectVerdict(data);
  const rawJson = JSON.stringify(data, null, 2);

  const sections = isArray
    ? renderReceiptChain(data)
    : `${renderStateRail(rec)}${renderSummary(rec)}${renderSqlSection(rec)}${renderFilteredRows(rec)}${renderCryptoProof(rec)}`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'" />
<title>${esc(title)}</title>
<style>
  :root {
    --canvas: #f7f7f5;
    --sheet: #ffffff;
    --ink: #141413;
    --muted: #57534e;
    --line: #e4e4e0;
    --subtle: #f3f3ef;
    --verified: #0f766e;
    --verified-bg: #f0fdfa;
    --transform: #1d4ed8;
    --transform-bg: #eff6ff;
    --denied: #9f1239;
    --denied-bg: #fff1f2;
    --focus: #1d4ed8;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --canvas: #111214;
      --sheet: #181a1e;
      --ink: #f2f2f0;
      --muted: #9ca3af;
      --line: #2a2e35;
      --subtle: #202329;
      --verified: #2dd4bf;
      --verified-bg: #0f2928;
      --transform: #60a5fa;
      --transform-bg: #172542;
      --denied: #fb7185;
      --denied-bg: #351521;
      --focus: #60a5fa;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--canvas);
    color: var(--ink);
    font: 15px/1.55 ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    padding: 32px 20px 56px;
  }
  .sheet {
    max-width: 960px;
    margin: 0 auto;
    background: var(--sheet);
    border: 1px solid var(--line);
    border-radius: 6px;
  }
  .doc-head {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: 16px;
    padding: 28px 32px 24px;
    border-bottom: 1px solid var(--line);
  }
  .doc-title {
    margin: 0;
    font-size: 22px;
    font-weight: 650;
    letter-spacing: -0.02em;
    line-height: 1.25;
  }
  .doc-sub {
    margin: 6px 0 0;
    color: var(--muted);
    font-size: 14px;
    max-width: 68ch;
  }
  .head-right {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .verdict {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 13px;
    font-weight: 600;
    border: 1px solid var(--line);
  }
  .verdict::before {
    content: "";
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: currentColor;
  }
  .verdict.verified { color: var(--verified); background: var(--verified-bg); border-color: color-mix(in srgb, var(--verified) 28%, transparent); }
  .verdict.transform { color: var(--transform); background: var(--transform-bg); border-color: color-mix(in srgb, var(--transform) 28%, transparent); }
  .verdict.denied { color: var(--denied); background: var(--denied-bg); border-color: color-mix(in srgb, var(--denied) 28%, transparent); }
  .verdict.neutral { color: var(--muted); background: var(--subtle); }
  .action-btn {
    appearance: none;
    background: var(--sheet);
    color: var(--ink);
    border: 1px solid var(--line);
    border-radius: 5px;
    padding: 5px 10px;
    font: 500 13px/1.3 inherit;
    cursor: pointer;
  }
  .action-btn:hover { background: var(--subtle); }
  .action-btn:focus-visible, summary:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
  .band {
    padding: 22px 32px;
    border-bottom: 1px solid var(--line);
  }
  .band:last-child { border-bottom: 0; }
  .band-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 14px;
  }
  h2 {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .band-note { font-size: 13px; color: var(--muted); font-variant-numeric: tabular-nums; }
  .rail {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(112px, 1fr));
    gap: 8px;
  }
  .rail-node {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 10px;
    border: 1px solid var(--line);
    border-radius: 4px;
    font-size: 12.5px;
  }
  .rail-num {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 11px;
    font-variant-numeric: tabular-nums;
    color: var(--muted);
  }
  .rail-label { font-weight: 500; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .rail-node.passed { background: var(--verified-bg); border-color: color-mix(in srgb, var(--verified) 30%, transparent); color: var(--verified); }
  .rail-node.passed .rail-num { color: var(--verified); }
  .rail-node.active { background: var(--verified); border-color: var(--verified); color: #ffffff; }
  .rail-node.active .rail-num { color: rgba(255, 255, 255, 0.8); }
  .rail-node.pending { color: var(--muted); opacity: 0.55; }
  .rail-break {
    margin-top: 12px;
    padding: 10px 12px;
    border-left: 3px solid var(--denied);
    background: var(--denied-bg);
    color: var(--denied);
    font-size: 13.5px;
    font-weight: 500;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .break-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--denied); flex: none; }
  .facts {
    margin: 0;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 14px 20px;
  }
  .fact dt { font-size: 12.5px; color: var(--muted); margin-bottom: 2px; }
  .fact dd { margin: 0; font-size: 14px; font-weight: 500; word-break: break-word; }
  .proof-list {
    margin: 0;
    display: grid;
    grid-template-columns: 1fr;
    border-top: 1px solid var(--line);
  }
  .proof-row {
    display: grid;
    grid-template-columns: 185px 1fr;
    gap: 12px;
    padding: 8px 0;
    border-bottom: 1px solid var(--line);
    align-items: baseline;
  }
  .proof-row dt { font-size: 13px; color: var(--muted); }
  .proof-row dd { margin: 0; font-size: 12.5px; word-break: break-all; }
  .code-block {
    margin: 0;
    padding: 14px 16px;
    background: var(--subtle);
    border: 1px solid var(--line);
    border-radius: 5px;
    overflow: auto;
    font: 12.5px/1.6 ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  }
  .sql-block { border-left: 3px solid var(--transform); }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { font-weight: 600; color: var(--muted); font-size: 12.5px; }
  .num { font-variant-numeric: tabular-nums; font-weight: 600; }
  .mono { font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 12.5px; }
  .muted { color: var(--muted); }
  .empty-note { margin: 0; color: var(--muted); font-size: 14px; }
  .tag { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }
  .tag.verified { color: var(--verified); background: var(--verified-bg); }
  .tag.transform { color: var(--transform); background: var(--transform-bg); }
  .tag.denied { color: var(--denied); background: var(--denied-bg); }
  details summary {
    cursor: pointer;
    font-weight: 600;
    font-size: 14px;
    color: var(--ink);
    list-style: none;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  details summary::-webkit-details-marker { display: none; }
  details[open] summary { margin-bottom: 12px; }
  .doc-foot {
    padding: 14px 32px;
    color: var(--muted);
    font-size: 12.5px;
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }
  @media (max-width: 640px) {
    body { padding: 14px 10px 32px; }
    .doc-head, .band, .doc-foot { padding-left: 18px; padding-right: 18px; }
    .proof-row { grid-template-columns: 1fr; gap: 2px; }
  }
  @media (prefers-reduced-motion: reduce) {
    * { transition: none !important; animation: none !important; }
  }
  @media print {
    body { background: #ffffff; padding: 0; }
    .sheet { border: 0; max-width: none; }
    .action-btn { display: none; }
  }
</style>
</head>
<body>
<main class="sheet">
  <header class="doc-head">
    <div>
      <h1 class="doc-title">${esc(title)}</h1>
      <p class="doc-sub">${esc(verdict.subtitle)}</p>
    </div>
    <div class="head-right">
      <span class="verdict ${verdict.tone}">${esc(verdict.label)}</span>
      <button type="button" class="action-btn" data-copy="${esc(rawJson)}">Copy JSON</button>
      <button type="button" class="action-btn" data-print="1">Print</button>
    </div>
  </header>
  ${sections}
  <section class="band">
    <details>
      <summary><span>Raw JSON payload</span><span class="band-note">Click to expand</span></summary>
      <pre class="code-block"><code>${esc(rawJson)}</code></pre>
    </details>
  </section>
  <footer class="doc-foot">
    <span>Agent Enforcement Boundary offline inspection dossier</span>
    <span>Zero external assets loaded</span>
  </footer>
</main>
<script>
document.addEventListener('click', function (ev) {
  var btn = ev.target && ev.target.closest ? ev.target.closest('button') : null;
  if (!btn) return;
  if (btn.dataset.print) { window.print(); return; }
  var text = btn.dataset.copy;
  if (text !== undefined && navigator.clipboard && navigator.clipboard.writeText) {
    var prev = btn.textContent;
    navigator.clipboard.writeText(text).then(function () {
      btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = prev; }, 1400);
    }).catch(function () {});
  }
});
</script>
</body>
</html>
`;
}
