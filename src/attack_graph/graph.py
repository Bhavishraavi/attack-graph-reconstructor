"""Causal attack-graph builder, cross-layer identity-pivot bridger, kill-chain tracer, and choke-point ranker."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from attack_graph.correlator import correlate_events
from attack_graph.models import (
    AttackEdge,
    AttackNode,
    ChokePoint,
    EntityType,
    IncidentReport,
    KillChainPath,
    LogSource,
    NormalizedEvent,
    Severity,
)
from attack_graph.parsers import parse_directory

SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _infer_entity_type(node_id: str) -> EntityType:
    if node_id.startswith("ip:"):
        ip_part = node_id.split(":", 1)[1]
        return EntityType.INTERNAL_IP if ip_part.startswith(("10.", "192.168.", "172.16.", "127.")) else EntityType.EXTERNAL_IP
    if node_id.startswith("web:"):
        return EntityType.WEB_ENDPOINT
    if node_id.startswith("user:"):
        return EntityType.LINUX_USER
    if node_id.startswith("host:"):
        return EntityType.HOST
    if node_id.startswith("iam:"):
        return EntityType.IAM_IDENTITY
    if node_id.startswith("k8s_sa:"):
        return EntityType.K8S_SA
    if node_id.startswith("data:") or ":secrets:" in node_id:
        return EntityType.DATA_STORE
    return EntityType.K8S_RESOURCE


def _ensure_node(
    nodes: dict[str, AttackNode],
    node_id: str,
    entity_type: EntityType | None,
    source: LogSource,
    sev: Severity,
    risk: float,
) -> AttackNode:
    etype = entity_type or _infer_entity_type(node_id)
    if node_id not in nodes:
        nodes[node_id] = AttackNode(
            node_id=node_id,
            label=node_id,
            entity_type=etype,
            sources_seen=[source],
            max_severity=sev,
            risk_score=round(risk, 3),
        )
    else:
        n = nodes[node_id]
        if source not in n.sources_seen:
            n.sources_seen.append(source)
        if SEVERITY_ORDER[sev] > SEVERITY_ORDER[n.max_severity]:
            n.max_severity = sev
        n.risk_score = round(max(n.risk_score, risk), 3)
    return nodes[node_id]


def build_attack_graph(
    events: list[NormalizedEvent],
    *,
    campaign_name: str = "incident_analysis",
) -> IncidentReport:
    """Build causal attack graph, trace monotonic kill chains, and rank choke points."""
    correlated = correlate_events(events)
    sus = sorted((e for e in correlated if e.suspicious), key=lambda e: e.timestamp_utc)

    # Suppress isolated single low/medium web-404 probe unless part of multi-event activity
    has_high_or_multi = any(SEVERITY_ORDER[e.severity] >= SEVERITY_ORDER[Severity.HIGH] for e in sus) or len(sus) >= 2
    if not has_high_or_multi:
        sus = []

    nodes: dict[str, AttackNode] = {}
    edges: list[AttackEdge] = []
    edge_seq = 1

    last_cred_host: str | None = None
    last_cred_ts: str = ""
    last_iam_target: str | None = None
    last_iam_ts: str = ""
    seen_bridges: set[tuple[str, str]] = set()

    for ev in sus:
        _ensure_node(nodes, ev.actor, ev.actor_type, ev.source, ev.severity, ev.risk_score)
        _ensure_node(nodes, ev.target, ev.target_type, ev.source, ev.severity, ev.risk_score)

        # Bridge 1: External/Internal source IP -> IAM or K8s identity actor
        if ev.src_ip and ev.source in (LogSource.CLOUDTRAIL, LogSource.K8S_AUDIT):
            ip_node = f"ip:{ev.src_ip}"
            if (ip_node in nodes or _infer_entity_type(ip_node) == EntityType.EXTERNAL_IP) and ip_node != ev.actor:
                if (ip_node, ev.actor) not in seen_bridges:
                    seen_bridges.add((ip_node, ev.actor))
                    _ensure_node(nodes, ip_node, _infer_entity_type(ip_node), ev.source, ev.severity, ev.risk_score * 0.9)
                    edges.append(
                        AttackEdge(
                            edge_id=f"EDGE-{edge_seq:04d}",
                            source_node=ip_node,
                            target_node=ev.actor,
                            timestamp_utc=ev.timestamp_utc,
                            source_log=ev.source,
                            action="SOURCE_IP_IDENTITY_PIVOT",
                            tactic="TA0001 Initial Access",
                            technique_id="T1078",
                            severity=ev.severity,
                            weight=round(ev.risk_score * 0.9, 3),
                            evidence=f"IP {ev.src_ip} authenticated as {ev.actor}",
                        )
                    )
                    edge_seq += 1

        # Bridge 2: Host credential dump -> CloudTrail IAM actor
        if ev.source == LogSource.AUTH_LOG and ev.action == "SUDO_EXEC" and ev.tactic == "TA0006 Credential Access":
            last_cred_host = ev.target
            last_cred_ts = ev.timestamp_utc
        elif ev.source == LogSource.CLOUDTRAIL and last_cred_host and ev.timestamp_utc >= last_cred_ts:
            if (last_cred_host, ev.actor) not in seen_bridges:
                seen_bridges.add((last_cred_host, ev.actor))
                edges.append(
                    AttackEdge(
                        edge_id=f"EDGE-{edge_seq:04d}",
                        source_node=last_cred_host,
                        target_node=ev.actor,
                        timestamp_utc=ev.timestamp_utc,
                        source_log=LogSource.CLOUDTRAIL,
                        action="CREDENTIAL_HARVEST_PIVOT",
                        tactic="TA0008 Lateral Movement",
                        technique_id="T1550",
                        severity=Severity.HIGH,
                        weight=0.88,
                        evidence=f"Credential read on {last_cred_host} precedes API activity as {ev.actor}",
                    )
                )
                edge_seq += 1

        # Bridge 3: IAM AssumeRole target -> K8s ServiceAccount / cluster actor
        if ev.source == LogSource.CLOUDTRAIL and "eks" in ev.target.lower() or (
            ev.source == LogSource.CLOUDTRAIL and ev.metadata.get("event_name") == "AssumeRole"
        ):
            last_iam_target = ev.target
            last_iam_ts = ev.timestamp_utc
        elif ev.source == LogSource.K8S_AUDIT and last_iam_target and ev.timestamp_utc >= last_iam_ts:
            if (last_iam_target, ev.actor) not in seen_bridges:
                seen_bridges.add((last_iam_target, ev.actor))
                edges.append(
                    AttackEdge(
                        edge_id=f"EDGE-{edge_seq:04d}",
                        source_node=last_iam_target,
                        target_node=ev.actor,
                        timestamp_utc=ev.timestamp_utc,
                        source_log=LogSource.K8S_AUDIT,
                        action="CLOUD_TO_K8S_PIVOT",
                        tactic="TA0008 Lateral Movement",
                        technique_id="T1078",
                        severity=Severity.HIGH,
                        weight=0.85,
                        evidence=f"IAM pivot {last_iam_target} followed by K8s action by {ev.actor}",
                    )
                )
                edge_seq += 1

        # Direct causal edge for the event itself
        edges.append(
            AttackEdge(
                edge_id=f"EDGE-{edge_seq:04d}",
                source_node=ev.actor,
                target_node=ev.target,
                timestamp_utc=ev.timestamp_utc,
                source_log=ev.source,
                action=ev.action,
                tactic=ev.tactic,
                technique_id=ev.technique_id,
                severity=ev.severity,
                weight=round(ev.risk_score, 3),
                evidence=ev.summary,
            )
        )
        edge_seq += 1

    # Identify patient-zero entry nodes and crown jewels reached
    in_degree: dict[str, int] = defaultdict(int)
    adj: dict[str, list[AttackEdge]] = defaultdict(list)
    for ed in edges:
        in_degree[ed.target_node] += 1
        adj[ed.source_node].append(ed)

    patient_zero: list[str] = []
    crown_jewels: list[str] = []
    for nid, node in nodes.items():
        if in_degree[nid] == 0 and node.entity_type in (EntityType.EXTERNAL_IP, EntityType.INTERNAL_IP, EntityType.LINUX_USER, EntityType.IAM_IDENTITY):
            node.is_patient_zero = True
            patient_zero.append(nid)
        if node.entity_type == EntityType.DATA_STORE or ":secrets:" in nid or "clusterrolebindings" in nid:
            node.is_crown_jewel = True
            crown_jewels.append(nid)

    if not patient_zero and edges:
        first_src = edges[0].source_node
        nodes[first_src].is_patient_zero = True
        patient_zero.append(first_src)

    # Trace temporally non-decreasing kill-chain paths via bounded DFS
    discovered_chains: list[KillChainPath] = []
    node_chain_hits: dict[str, int] = defaultdict(int)

    def _dfs(cur: str, last_ts: str, path_nodes: list[str], path_edges: list[AttackEdge], visited: set[str]) -> None:
        extended = False
        for ed in adj.get(cur, []):
            if ed.target_node not in visited and ed.timestamp_utc >= last_ts and len(path_nodes) < 12:
                extended = True
                visited.add(ed.target_node)
                _dfs(ed.target_node, ed.timestamp_utc, path_nodes + [ed.target_node], path_edges + [ed], visited)
                visited.remove(ed.target_node)
        if not extended and len(path_edges) >= 2:
            tactics_seq: list[str] = []
            for e in path_edges:
                if e.tactic and (not tactics_seq or tactics_seq[-1] != e.tactic):
                    tactics_seq.append(e.tactic)
            total_r = round(sum(e.weight for e in path_edges) + (1.0 if nodes[path_nodes[-1]].is_crown_jewel else 0.0), 3)
            discovered_chains.append(
                KillChainPath(
                    chain_id="",
                    nodes=path_nodes,
                    edges=[e.edge_id for e in path_edges],
                    tactics=tactics_seq,
                    total_risk=total_r,
                    start_time_utc=path_edges[0].timestamp_utc,
                    end_time_utc=path_edges[-1].timestamp_utc,
                    summary=" -> ".join(path_nodes),
                )
            )

    for root in patient_zero:
        _dfs(root, "", [root], [], {root})

    discovered_chains.sort(key=lambda k: (k.total_risk, len(k.edges)), reverse=True)
    unique_chains: list[KillChainPath] = []
    seen_summaries: set[str] = set()
    for ch in discovered_chains:
        if ch.summary not in seen_summaries:
            seen_summaries.add(ch.summary)
            unique_chains.append(ch)
    top_chains = unique_chains[:8]
    for idx, ch in enumerate(top_chains, start=1):
        ch.chain_id = f"CHAIN-{idx:02d}"
        for mid in ch.nodes[1:-1]:
            node_chain_hits[mid] += 1

    # Rank intermediate pivot choke points for immediate remediation
    choke_points: list[ChokePoint] = []
    for nid, hits in sorted(node_chain_hits.items(), key=lambda kv: (-kv[1], kv[0])):
        n = nodes[nid]
        if n.entity_type == EntityType.IAM_IDENTITY:
            rec = f"Revoke active STS sessions & rotate access keys for {nid}"
        elif n.entity_type == EntityType.K8S_SA:
            rec = f"Delete RoleBindings & rotate token for {nid}"
        elif n.entity_type in (EntityType.HOST, EntityType.LINUX_USER):
            rec = f"Isolate host / lock SSH & sudo access for {nid}"
        else:
            rec = f"Block traffic / quarantine entity {nid}"
        choke_points.append(
            ChokePoint(
                node_id=nid,
                betweenness_hits=hits,
                severity=n.max_severity,
                recommended_action=rec,
            )
        )

    compromise = len(sus) > 0 and (
        any(SEVERITY_ORDER[e.severity] >= SEVERITY_ORDER[Severity.HIGH] for e in sus) or len(top_chains) > 0
    )
    tactics_obs = sorted({e.tactic for e in edges if e.tactic})
    techs_obs = sorted({e.technique_id for e in edges if e.technique_id})

    # Blast radius combines highest severity, breadth of distinct tactics, crown jewels reached, and distinct nodes
    if not compromise:
        blast = 0.0
    else:
        raw_blast = (
            len(tactics_obs) * 12.0
            + len(crown_jewels) * 16.0
            + min(len(nodes), 10) * 2.5
            + (12.0 if any(e.severity == Severity.CRITICAL for e in edges) else 4.0)
        )
        blast = round(min(100.0, raw_blast), 1)

    return IncidentReport(
        campaign_name=campaign_name,
        total_events_ingested=len(events),
        suspicious_events_correlated=len(sus),
        compromise_detected=compromise,
        blast_radius_score=blast,
        patient_zero=sorted(patient_zero),
        crown_jewels_reached=sorted(crown_jewels),
        tactics_observed=tactics_obs,
        techniques_observed=techs_obs,
        nodes=list(nodes.values()),
        edges=edges,
        kill_chains=top_chains,
        timeline=sus,
        choke_points=choke_points[:5],
    )


def reconstruct_from_directory(directory: str | Path) -> IncidentReport:
    dir_path = Path(directory)
    events = parse_directory(dir_path)
    return build_attack_graph(events, campaign_name=dir_path.name)
