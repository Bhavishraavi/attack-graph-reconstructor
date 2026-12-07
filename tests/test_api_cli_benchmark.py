"""Tests for FastAPI SVG explorer endpoints, CLI commands, and 6-campaign benchmark."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from attack_graph.api import app
from attack_graph.benchmark import run_benchmark
from attack_graph.cli import main as cli_main


def test_six_campaign_benchmark_accuracy() -> None:
    summary = run_benchmark()
    assert summary.total_campaigns == 6
    assert summary.campaign_recall == 1.0
    assert summary.campaign_precision == 1.0
    assert summary.false_positive_rate == 0.0
    assert summary.avg_stage_recall == 1.0
    assert all(c.passed for c in summary.campaigns)


def test_fastapi_explorer_endpoints() -> None:
    client = TestClient(app)

    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"

    ui = client.get("/")
    assert ui.status_code == 200
    assert "Kill-Chain" in ui.text

    sample = client.get("/sample-graph")
    assert sample.status_code == 200
    data = sample.json()
    assert data["report"]["compromise_detected"] is True
    assert "<svg" in data["svg"]

    stix = client.post(
        "/stix",
        json={
            "campaign_name": "api_test",
            "cloudtrail_text": '{"eventTime":"2026-12-06T11:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","sourceIPAddress":"203.0.113.99","userIdentity":{"userName":"dev"},"requestParameters":{"userName":"admin"}}',
        },
    )
    assert stix.status_code == 200
    assert stix.json()["type"] == "bundle"

    bench = client.post("/benchmark")
    assert bench.status_code == 200
    assert bench.json()["campaign_recall"] == 1.0


def test_cli_reconstruct_and_benchmark(tmp_path: Path, capsys) -> None:
    sample_dir = Path(__file__).resolve().parents[1] / "examples" / "campaign_cloud_pivot"
    html_out = tmp_path / "incident.html"
    stix_out = tmp_path / "incident.stix.json"

    assert cli_main(["reconstruct", str(sample_dir), "--format", "html", "--output", str(html_out)]) == 0
    assert html_out.exists()
    assert "<svg" in html_out.read_text(encoding="utf-8")

    assert cli_main(["reconstruct", str(sample_dir), "--format", "stix", "--output", str(stix_out)]) == 0
    assert json.loads(stix_out.read_text(encoding="utf-8"))["type"] == "bundle"

    capsys.readouterr()
    assert cli_main(["benchmark", "--format", "json", "--min-recall", "1.0", "--min-precision", "1.0"]) == 0
    bdata = json.loads(capsys.readouterr().out)
    assert bdata["campaign_recall"] == 1.0
    assert bdata["false_positive_rate"] == 0.0
