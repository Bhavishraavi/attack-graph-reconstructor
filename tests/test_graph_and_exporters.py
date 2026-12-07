"""Tests for causal graph construction, kill-chain DFS tracing, choke points, STIX, and SVG HTML."""

from pathlib import Path

from attack_graph.exporters import export_html, export_markdown, export_stix_bundle
from attack_graph.graph import reconstruct_from_directory


def test_reconstruct_example_cloud_pivot_campaign() -> None:
    sample_dir = Path(__file__).resolve().parents[1] / "examples" / "campaign_cloud_pivot"
    report = reconstruct_from_directory(sample_dir)

    assert report.compromise_detected is True
    assert report.blast_radius_score > 70.0
    assert "ip:185.220.101.42" in report.patient_zero
    assert "data:prod-customer-backups" in report.crown_jewels_reached
    assert "k8s:prod/secrets:db-master" in report.crown_jewels_reached
    assert len(report.kill_chains) >= 1
    assert len(report.choke_points) >= 1

    # Confirm kill-chain edges obey monotonic timestamps
    chain_edge_map = {e.edge_id: e for e in report.edges}
    top = report.kill_chains[0]
    ts_seq = [chain_edge_map[eid].timestamp_utc for eid in top.edges]
    assert ts_seq == sorted(ts_seq)

    md = export_markdown(report)
    assert "Reconstructed Kill Chains" in md

    stix = export_stix_bundle(report)
    assert stix["type"] == "bundle"
    types = {obj["type"] for obj in stix["objects"]}
    assert {"ipv4-addr", "identity", "attack-pattern", "relationship"}.issubset(types)

    html_doc = export_html(report)
    assert "<svg" in html_doc
    assert "prod-customer-backups" in html_doc
