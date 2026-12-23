// Zero-dependency self-contained HTML report generator for `boundary inspect --html`.
// Strictly escapes all dynamic strings to prevent XSS when inspecting untrusted receipts or payloads.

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
];

function renderPipeline(data: Record<string, unknown>): string {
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
  const isErr = terminal !== '' && !HAPPY_PATH.includes(terminal);

  const pills = HAPPY_PATH.map((s) => {
    const cls = visited.has(s) ? (s === terminal ? 'pill current' : 'pill pass') : 'pill idle';
    return `<span class="${cls}">${esc(s)}</span>`;
  });
  if (isErr) {
    pills.push(`<span class="pill err">${esc(terminal)}</span>`);
  }
  return `<section class="card"><h2>Execution State Pipeline</h2><div class="pipeline">${pills.join('<span class="arrow">&rarr;</span>')}</div></section>`;
}

function renderSqlCard(data: Record<string, unknown>): string {
  if (typeof data.effective_sql !== 'string') return '';
  return `<section class="card"><h2>Effective SQL (AST Narrowed)</h2><pre class="sql">${esc(data.effective_sql)}</pre></section>`;
}

function renderReceiptChain(items: unknown[]): string {
  const rows = items
    .filter((it): it is Record<string, unknown> => it !== null && typeof it === 'object')
    .map((r, i) => {
      const prev = r.prev_receipt_hash === null ? 'GENESIS (null)' : String(r.prev_receipt_hash ?? '').slice(0, 16) + '...';
      const sig = String(r.signature ?? '').slice(0, 20) + '...';
      return `<tr><td>${esc(r.sequence ?? i)}</td><td>${esc(r.operation ?? '')}</td><td>${esc(r.principal ?? '')}</td><td><span class="badge">${esc(r.decision ?? '')}</span></td><td>${esc(r.effect_status ?? '')}</td><td class="mono">${esc(prev)}</td><td class="mono">${esc(sig)}</td></tr>`;
    })
    .join('');
  return `<section class="card"><h2>Receipt Hash Chain (${items.length} links)</h2><div class="table-wrap"><table><thead><tr><th>Seq</th><th>Operation</th><th>Principal</th><th>Decision</th><th>Effect</th><th>Prev Hash</th><th>Signature</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
}

function renderSummary(data: Record<string, unknown>): string {
  const keys = ['decision', 'state', 'reason', 'replayed', 'policy_version', 'action_id', 'principal', 'resource', 'operation', 'effect_status'];
  const entries = keys.filter((k) => data[k] !== undefined);
  if (entries.length === 0) return '';
  const items = entries
    .map((k) => `<div class="kv"><div class="k">${esc(k)}</div><div class="v">${esc(typeof data[k] === 'object' ? JSON.stringify(data[k]) : data[k])}</div></div>`)
    .join('');
  return `<section class="card"><h2>Summary</h2><div class="grid">${items}</div></section>`;
}

export function renderInspectHtml(data: unknown, title = 'Agent Enforcement Boundary Report'): string {
  const isArray = Array.isArray(data);
  const rec = !isArray && data !== null && typeof data === 'object' ? (data as Record<string, unknown>) : {};
  const bodySections = isArray
    ? renderReceiptChain(data)
    : `${renderSummary(rec)}${renderPipeline(rec)}${renderSqlCard(rec)}`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${esc(title)}</title>
<style>
  :root { --bg:#0b1020; --panel:#121a2e; --border:#24324f; --text:#e5ecf8; --muted:#93a4c3; --ok:#2dd4bf; --ok-bg:#0d2f33; --err:#fb7185; --err-bg:#3b1220; --accent:#60a5fa; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:radial-gradient(circle at top right,#162447,var(--bg) 55%); color:var(--text); padding:28px; }
  .wrap { max-width:1100px; margin:0 auto; }
  header { display:flex; align-items:center; justify-content:space-between; margin-bottom:20px; padding-bottom:14px; border-bottom:1px solid var(--border); }
  h1 { font-size:20px; margin:0; letter-spacing:-0.01em; }
  .sub { color:var(--muted); font-size:12px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:18px 20px; margin-bottom:16px; box-shadow:0 8px 24px rgba(0,0,0,.25); }
  h2 { font-size:13px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); margin:0 0 12px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; }
  .kv { background:rgba(255,255,255,.02); border:1px solid var(--border); border-radius:8px; padding:10px 12px; }
  .k { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.06em; }
  .v { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:13px; margin-top:4px; word-break:break-word; }
  .pipeline { display:flex; flex-wrap:wrap; align-items:center; gap:6px; }
  .pill { font-size:11px; font-weight:600; padding:5px 9px; border-radius:999px; border:1px solid var(--border); }
  .pill.pass { color:var(--ok); background:var(--ok-bg); border-color:#155e63; }
  .pill.current { color:#0b1020; background:var(--ok); border-color:var(--ok); }
  .pill.err { color:var(--err); background:var(--err-bg); border-color:#881337; }
  .pill.idle { color:var(--muted); opacity:.5; }
  .arrow { color:var(--muted); font-size:12px; }
  pre { margin:0; padding:14px; border-radius:8px; background:#070b16; border:1px solid var(--border); overflow:auto; font:12px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace; color:#dbeafe; }
  pre.sql { color:#6ee7b7; }
  .table-wrap { overflow:auto; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:600; text-transform:uppercase; letter-spacing:.05em; font-size:11px; }
  .badge { display:inline-block; padding:2px 7px; border-radius:6px; background:var(--ok-bg); color:var(--ok); font-weight:600; font-size:11px; }
  .mono { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; color:var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>${esc(title)}</h1>
      <div class="sub">Zero-dependency offline inspection report generated by agent-enforcement-boundary</div>
    </div>
    <span class="badge">OFFLINE</span>
  </header>
  ${bodySections}
  <section class="card">
    <h2>Raw JSON Payload</h2>
    <pre>${esc(JSON.stringify(data, null, 2))}</pre>
  </section>
</div>
</body>
</html>
`;
}
