"""FastAPI incident attack-graph reconstruction API and live SVG Graph Explorer UI."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from attack_graph.benchmark import build_benchmark_campaigns, run_benchmark
from attack_graph.exporters import export_stix_bundle, render_svg_graph
from attack_graph.graph import build_attack_graph
from attack_graph.parsers import parse_raw_logs

app = FastAPI(
    title="attack-graph-reconstructor",
    version="0.1.0",
    description="Cross-source incident timeline and causal kill-chain graph engine.",
)


class LogsPayload(BaseModel):
    campaign_name: str = "custom_incident"
    nginx_text: str = ""
    auth_text: str = ""
    cloudtrail_text: str = ""
    k8s_text: str = ""


def _default_campaign_logs() -> LogsPayload:
    camp = build_benchmark_campaigns()[0]
    return LogsPayload(
        campaign_name=camp["campaign_id"],
        nginx_text=camp["logs"]["nginx"],
        auth_text=camp["logs"]["auth"],
        cloudtrail_text=camp["logs"]["cloudtrail"],
        k8s_text=camp["logs"]["k8s"],
    )


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>attack-graph-reconstructor — Multi-Cloud Kill-Chain Explorer</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0B1120; color: #E2E8F0; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 26px 20px; }
  h1 { margin: 0 0 6px; font-size: 1.7rem; color: #F8FAFC; }
  .sub { color: #94A3B8; margin-bottom: 18px; }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 16px; }
  .card { background: #131C31; border: 1px solid #28354E; border-radius: 12px; padding: 16px; margin-bottom: 16px; }
  .k { font-size: 0.78rem; color: #94A3B8; text-transform: uppercase; letter-spacing: .04em; }
  .v { font-size: 1.38rem; font-weight: 700; color: #38BDF8; margin-top: 6px; }
  button { background: #0284C7; border: 1px solid #38BDF8; color: #F8FAFC; padding: 9px 15px; border-radius: 8px; font-weight: 600; cursor: pointer; }
  button:hover { background: #0369A1; }
  table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1E293B; }
  th { color: #94A3B8; }
</style>
</head>
<body>
<div class="wrap">
  <h1>attack-graph-reconstructor — Kill-Chain &amp; Incident Timeline Engine</h1>
  <div class="sub">Correlates Nginx, auth.log, AWS CloudTrail, and Kubernetes Audit events into causal attack graphs and STIX 2.1 bundles.</div>
  <div class="stats" id="stats"></div>
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <strong>Causal Attack Graph (Patient Zero &rarr; Pivot Identities &rarr; Crown Jewels)</strong>
      <button onclick="runBench()">Run 6-Campaign Benchmark</button>
    </div>
    <div id="svgHost"></div>
    <pre id="benchOut" style="display:none;background:#0D1117;padding:12px;border-radius:8px;margin-top:12px;"></pre>
  </div>
  <div class="card">
    <strong>Top Reconstructed Kill Chains &amp; Choke-Point Remediations</strong>
    <div id="chains" style="margin-top:10px;"></div>
  </div>
</div>
<script>
async function loadDemo() {
  const res = await fetch('/sample-graph');
  const d = await res.json();
  const r = d.report;
  document.getElementById('stats').innerHTML = `
    <div class="card"><div class="k">Blast Radius Score</div><div class="v" style="color:#FB7185">${r.blast_radius_score} / 100</div></div>
    <div class="card"><div class="k">Events Correlated</div><div class="v">${r.suspicious_events_correlated} / ${r.total_events_ingested}</div></div>
    <div class="card"><div class="k">Patient Zero</div><div class="v" style="font-size:1.05rem;color:#FBBF24">${r.patient_zero.join(', ') || 'None'}</div></div>
    <div class="card"><div class="k">Crown Jewels Reached</div><div class="v" style="font-size:1.0rem;color:#34D399">${r.crown_jewels_reached.join(', ') || 'None'}</div></div>
  `;
  document.getElementById('svgHost').innerHTML = d.svg;
  const chainHtml = r.kill_chains.slice(0, 3).map(c => `<div style="margin-bottom:8px;"><code>${c.chain_id}</code> (risk ${c.total_risk.toFixed(2)}): <code>${c.summary}</code></div>`).join('');
  const chokeHtml = '<table><thead><tr><th>Choke Point</th><th>Hits</th><th>Recommended Containment</th></tr></thead><tbody>' +
    r.choke_points.map(cp => `<tr><td><code>${cp.node_id}</code></td><td>${cp.betweenness_hits}</td><td>${cp.recommended_action}</td></tr>`).join('') + '</tbody></table>';
  document.getElementById('chains').innerHTML = chainHtml + chokeHtml;
}
async function runBench() {
  const res = await fetch('/benchmark', { method: 'POST' });
  const data = await res.json();
  const el = document.getElementById('benchOut');
  el.style.display = 'block';
  el.textContent = JSON.stringify({
    total_campaigns: data.total_campaigns,
    campaign_recall: data.campaign_recall,
    campaign_precision: data.campaign_precision,
    false_positive_rate: data.false_positive_rate,
    avg_stage_recall: data.avg_stage_recall,
    throughput_events_per_sec: data.throughput_events_per_sec
  }, null, 2);
}
loadDemo();
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
def dashboard() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_HTML)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "engine": "attack-graph-reconstructor"}


@app.get("/sample-graph")
def sample_graph() -> dict[str, object]:
    payload = _default_campaign_logs()
    events = parse_raw_logs(
        nginx_text=payload.nginx_text,
        auth_text=payload.auth_text,
        cloudtrail_text=payload.cloudtrail_text,
        k8s_text=payload.k8s_text,
    )
    report = build_attack_graph(events, campaign_name=payload.campaign_name)
    return {"report": report.model_dump(), "svg": render_svg_graph(report)}


@app.post("/reconstruct")
def reconstruct(req: LogsPayload) -> dict[str, object]:
    events = parse_raw_logs(
        nginx_text=req.nginx_text,
        auth_text=req.auth_text,
        cloudtrail_text=req.cloudtrail_text,
        k8s_text=req.k8s_text,
    )
    report = build_attack_graph(events, campaign_name=req.campaign_name)
    return {"report": report.model_dump(), "svg": render_svg_graph(report)}


@app.post("/stix")
def reconstruct_stix(req: LogsPayload) -> dict[str, object]:
    events = parse_raw_logs(
        nginx_text=req.nginx_text,
        auth_text=req.auth_text,
        cloudtrail_text=req.cloudtrail_text,
        k8s_text=req.k8s_text,
    )
    report = build_attack_graph(events, campaign_name=req.campaign_name)
    return export_stix_bundle(report)


@app.post("/benchmark")
def benchmark_endpoint() -> dict[str, object]:
    return run_benchmark().model_dump()
