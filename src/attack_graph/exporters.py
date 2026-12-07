"""Incident report exporters: STIX 2.1 bundle, analyst Markdown, and standalone SVG/HTML graph viewer."""

from __future__ import annotations

import html
import uuid

from attack_graph.models import AttackNode, EntityType, IncidentReport, Severity


def export_markdown(report: IncidentReport) -> str:
    lines = [
        f"# Incident Attack-Graph Report — `{report.campaign_name}`",
        "",
        f"- **Compromise Detected:** `{'YES' if report.compromise_detected else 'NO (CLEAN)'}`",
        f"- **Blast Radius Score:** `{report.blast_radius_score} / 100.0`",
        f"- **Events Ingested:** `{report.total_events_ingested}` total → `{report.suspicious_events_correlated}` correlated suspicious events",
        f"- **Patient Zero Entry Points:** {', '.join(f'`{p}`' for p in report.patient_zero) or 'None'}",
        f"- **Crown Jewels Reached:** {', '.join(f'`{c}`' for c in report.crown_jewels_reached) or 'None'}",
        f"- **MITRE ATT&CK Tactics:** {', '.join(f'`{t}`' for t in report.tactics_observed) or 'None'}",
        "",
    ]
    if report.kill_chains:
        lines.extend(["## Reconstructed Kill Chains", ""])
        for ch in report.kill_chains[:5]:
            lines.append(f"- **`{ch.chain_id}`** (risk `{ch.total_risk:.2f}` | `{ch.start_time_utc}` → `{ch.end_time_utc}`):")
            lines.append(f"  - Path: `{ch.summary}`")
            lines.append(f"  - Stages: {' → '.join(ch.tactics)}")
        lines.append("")

    if report.choke_points:
        lines.extend(
            [
                "## Priority Choke-Point Remediations",
                "",
                "| Entity | Severity | Kill-Chain Hits | Recommended Containment |",
                "| --- | --- | --- | --- |",
            ]
        )
        for cp in report.choke_points:
            lines.append(f"| `{cp.node_id}` | `{cp.severity.value.upper()}` | {cp.betweenness_hits} | {cp.recommended_action} |")
        lines.append("")

    if report.timeline:
        lines.extend(
            [
                "## Chronological Incident Timeline",
                "",
                "| Timestamp (UTC) | Source | Actor | Action | Target | Technique |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for ev in report.timeline:
            lines.append(
                f"| `{ev.timestamp_utc}` | `{ev.source.value}` | `{ev.actor}` | `{ev.action}` | `{ev.target}` | `{ev.technique_id}` |"
            )
    return "\n".join(lines)


def export_stix_bundle(report: IncidentReport) -> dict[str, object]:
    """Export correlated entities, MITRE attack-patterns, and causal relationships as STIX 2.1 JSON."""
    objects: list[dict[str, object]] = []
    node_stix_id: dict[str, str] = {}

    for node in report.nodes:
        stix_type = "ipv4-addr" if node.entity_type in (EntityType.EXTERNAL_IP, EntityType.INTERNAL_IP) else "identity"
        sid = f"{stix_type}--{uuid.uuid5(uuid.NAMESPACE_DNS, f'attack-graph:{node.node_id}')}"
        node_stix_id[node.node_id] = sid
        if stix_type == "ipv4-addr":
            objects.append({"type": "ipv4-addr", "spec_version": "2.1", "id": sid, "value": node.node_id.split(":", 1)[1]})
        else:
            objects.append(
                {
                    "type": "identity",
                    "spec_version": "2.1",
                    "id": sid,
                    "name": node.node_id,
                    "identity_class": node.entity_type.value,
                }
            )

    for tech in report.techniques_observed:
        apid = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, f'mitre:{tech}')}"
        objects.append(
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": apid,
                "name": tech,
                "external_references": [{"source_name": "mitre-attack", "external_id": tech}],
            }
        )

    for ed in report.edges:
        src_sid = node_stix_id.get(ed.source_node)
        dst_sid = node_stix_id.get(ed.target_node)
        if src_sid and dst_sid:
            rid = f"relationship--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{ed.edge_id}:{ed.source_node}:{ed.target_node}:{ed.timestamp_utc}')}"
            objects.append(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": rid,
                    "relationship_type": ed.action.lower().replace("_", "-"),
                    "source_ref": src_sid,
                    "target_ref": dst_sid,
                    "description": ed.evidence,
                }
            )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(uuid.NAMESPACE_DNS, f'bundle:{report.campaign_name}:{len(objects)}')}",
        "objects": objects,
    }


def _layer_for_entity(node: AttackNode) -> int:
    if node.is_patient_zero or node.entity_type in (EntityType.EXTERNAL_IP, EntityType.INTERNAL_IP):
        return 0
    if node.entity_type in (EntityType.WEB_ENDPOINT, EntityType.LINUX_USER, EntityType.HOST):
        return 1
    if node.entity_type in (EntityType.IAM_IDENTITY, EntityType.K8S_SA, EntityType.K8S_RESOURCE):
        return 2
    return 3


def render_svg_graph(report: IncidentReport, width: int = 1040, height: int = 420) -> str:
    """Render an interactive dark-slate SVG causal attack graph directly from IncidentReport."""
    if not report.nodes:
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} 140" '
            'style="width:100%;background:#0F172A;border-radius:10px;">'
            '<text x="50%" y="52%" text-anchor="middle" fill="#34D399" font-size="16" font-family="system-ui">'
            'No suspicious attack graph edges detected (All telemetry matches benign operational baseline).</text></svg>'
        )

    cols: dict[int, list[AttackNode]] = {0: [], 1: [], 2: [], 3: []}
    for n in report.nodes:
        cols[_layer_for_entity(n)].append(n)

    pos: dict[str, tuple[int, int]] = {}
    col_xs = [130, 390, 650, 910]
    for col_idx in range(4):
        items = cols[col_idx]
        if not items:
            continue
        gap = height // (len(items) + 1)
        for i, node in enumerate(items, start=1):
            pos[node.node_id] = (col_xs[col_idx], i * gap)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" style="width:100%;background:#0F172A;border-radius:12px;border:1px solid #28354E;">',
        '<defs><marker id="arrRed" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" fill="#FB7185"/></marker>'
        '<marker id="arrCyan" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" fill="#38BDF8"/></marker></defs>',
    ]

    for ed in report.edges:
        if ed.source_node not in pos or ed.target_node not in pos:
            continue
        x1, y1 = pos[ed.source_node]
        x2, y2 = pos[ed.target_node]
        is_crit = ed.severity in (Severity.HIGH, Severity.CRITICAL)
        col = "#FB7185" if is_crit else "#38BDF8"
        mark = "url(#arrRed)" if is_crit else "url(#arrCyan)"
        dash = ' stroke-dasharray="6,4"' if "PIVOT" in ed.action else ""
        parts.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{col}" stroke-width="2.2" marker-end="{mark}"{dash}>'
            f'<title>{html.escape(ed.action)}: {html.escape(ed.evidence)}</title></line>'
        )

    for n in report.nodes:
        cx, cy = pos[n.node_id]
        stroke = "#F43F5E" if (n.is_crown_jewel or n.max_severity == Severity.CRITICAL) else ("#F59E0B" if n.is_patient_zero else "#38BDF8")
        parts.append(
            f'<g><rect x="{cx - 92}" y="{cy - 22}" width="184" height="44" rx="10" fill="#131C31" stroke="{stroke}" stroke-width="2"/>'
            f'<text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#F8FAFC" font-size="11.5" font-family="ui-monospace,Consolas,monospace">'
            f'{html.escape(n.label[:25])}</text>'
            f'<title>{html.escape(n.node_id)} ({n.entity_type.value}) | max_sev={n.max_severity.value}</title></g>'
        )

    parts.append("</svg>")
    return "".join(parts)


def export_html(report: IncidentReport) -> str:
    svg = render_svg_graph(report)
    rows = "".join(
        f"<tr><td><code>{html.escape(e.timestamp_utc)}</code></td><td><code>{html.escape(e.source.value)}</code></td>"
        f"<td><code>{html.escape(e.actor)}</code></td><td><code>{html.escape(e.action)}</code></td>"
        f"<td><code>{html.escape(e.target)}</code></td><td><code>{html.escape(e.technique_id)}</code></td></tr>"
        for e in report.timeline
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"/>
<title>Attack Graph Report — {html.escape(report.campaign_name)}</title>
<style>body{{margin:0;padding:24px;background:#0B1120;color:#E2E8F0;font-family:system-ui,sans-serif;}}
.wrap{{max-width:1120px;margin:0 auto;}} .card{{background:#131C31;border:1px solid #28354E;border-radius:12px;padding:18px;margin-bottom:16px;}}
table{{width:100%;border-collapse:collapse;font-size:.85rem;}} th,td{{padding:8px;border-bottom:1px solid #1E293B;text-align:left;}}</style>
</head><body><div class="wrap">
<h1>Attack-Graph Incident Report: {html.escape(report.campaign_name)}</h1>
<p>Compromise Detected: <strong>{report.compromise_detected}</strong> | Blast Radius: <strong>{report.blast_radius_score}/100</strong> | Events: {report.suspicious_events_correlated}/{report.total_events_ingested}</p>
<div class="card">{svg}</div>
<div class="card"><h3>Correlated Timeline</h3><table><thead><tr><th>Time (UTC)</th><th>Source</th><th>Actor</th><th>Action</th><th>Target</th><th>Technique</th></tr></thead><tbody>{rows}</tbody></table></div>
</div></body></html>"""
