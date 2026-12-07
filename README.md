# Cross-Source Incident Timeline & Attack-Graph Engine (`attack-graph-reconstructor`)

[![CI](https://github.com/Bhavishraavi/attack-graph-reconstructor/actions/workflows/ci.yml/badge.svg)](https://github.com/Bhavishraavi/attack-graph-reconstructor/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![Tests](https://img.shields.io/badge/tests-6%20passed-brightgreen.svg)

A multi-cloud incident correlation and causal kill-chain reconstruction engine that ingests noisy **Nginx access logs**, **Linux `auth.log`**, **AWS CloudTrail JSON/JSONL**, and **Kubernetes Audit streams**, suppresses routine operational background traffic, links cross-layer identity pivots, ranks minimal containment choke points, and exports **STIX 2.1 bundles**, **Markdown incident timelines**, and **interactive SVG/HTML attack graphs**.

<p align="center">
  <img src="assets/banner.png" alt="attack-graph-reconstructor Banner" width="100%" />
</p>

---

## How It Works (End-to-End Pipeline & Cloud Pivot Example)

![How Cross-Source Attack-Graph Reconstruction Works](assets/how_it_works.png)

### Core Capabilities
- **Heterogeneous Telemetry Ingestion:** Normalizes timestamps to UTC across Nginx Combined logs, OpenSSH/`sudo` syslog entries, AWS CloudTrail (`AssumeRole`, `CreateAccessKey`, `GetSecretValue`, `GetObject`), and Kubernetes Audit API logs (`pods/exec`, `secrets`, `clusterrolebindings`).
- **Noise Suppression & MITRE ATT&CK Enrichment:** Separates harmless healthchecks (`/healthz`), routine `DescribeInstances`, and isolated single `404` probes from coordinated reconnaissance (`T1595`), SSH brute-force (`T1110`), credential dumps (`T1552`), IAM/K8s escalation (`T1098`/`T1078`), container exec (`T1609`), and S3 data exfiltration (`T1530`).
- **Cross-Layer Identity-Pivot Bridging:** Connects external attacker IPs → compromised bastion Linux users → stolen AWS IAM roles → Kubernetes ServiceAccounts → crown-jewel data stores into unified, time-ordered DFS kill chains.
- **Choke-Point Containment Ranker:** Scores intermediate hubs by how many reconstructed kill-chain paths traverse them, highlighting which credential/session revocation cuts the maximum number of paths.

---

## CLI & Multi-Campaign Benchmark Preview

![CLI Benchmark and Attack Graph Reconstruction Output](assets/terminal_demo.png)

### Observed 6-Campaign Benchmark Results

Evaluated via `attack-graph benchmark --min-recall 1.0 --min-precision 1.0`:

- **Campaigns Evaluated:** `6` (`4` multi-stage attack campaigns mixed with background noise + `2` noisy pure-benign baselines across `381` total events)
- **Campaign Recall:** **`100.0%`** | **Precision:** **`100.0%`** | **Benign FPR:** **`0.0%`**
- **Average Kill-Chain Stage Recall:** **`100.0%`**
- **Processing Throughput:** **`>12,600` events/sec** (`12,646` events/sec observed across `381` events)

| Campaign | Compromise Expected / Detected | Stage Recall | Crown Jewels Reached | Result |
| --- | --- | --- | --- | --- |
| `CAMP-ATK-01-MULTI-CLOUD` | `True` / `True` | `100%` | `data:prod-customer-backups`, `k8s:prod/secrets:db-master` | **PASS** |
| `CAMP-ATK-02-SSRF-SECRET` | `True` / `True` | `100%` | `data:stripe-api-key` | **PASS** |
| `CAMP-ATK-03-SSH-IAM-EXFIL` | `True` / `True` | `100%` | `data:prod-finance-ledger` | **PASS** |
| `CAMP-ATK-04-K8S-PRIVESC` | `True` / `True` | `100%` | `k8s:kube-system/clusterrolebindings:escalated-admin`, `k8s:kube-system/secrets:cluster-signing-key` | **PASS** |
| `CAMP-BEN-01-PROD-BASELINE` | `False` / `False` | `100%` | `None` | **PASS** |
| `CAMP-BEN-02-SINGLE-404` | `False` / `False` | `100%` | `None` | **PASS** |

---

## Quick Start

```powershell
# Install package
pip install -e .

# Run full pytest suite (6 tests)
python -m pytest -v

# Run 6-campaign cross-source benchmark gate
attack-graph benchmark --min-recall 1.0 --min-precision 1.0

# Reconstruct a multi-cloud campaign into Markdown, STIX 2.1, or Interactive SVG HTML
attack-graph reconstruct examples/campaign_cloud_pivot --format markdown
attack-graph reconstruct examples/campaign_cloud_pivot --format stix --output reports/incident.stix.json
attack-graph reconstruct examples/campaign_cloud_pivot --format html --output reports/attack_graph.html
```

### Interactive FastAPI SVG Explorer

```powershell
uvicorn attack_graph.api:app --reload
```

- `GET /` — Interactive Dark-Slate SVG Attack Graph & Choke-Point Explorer Dashboard
- `GET /health` — Health check
- `GET /sample-graph` — Preloaded reconstructed multi-cloud pivot campaign + SVG graph
- `POST /reconstruct` — Correlate custom raw Nginx/SSH/CloudTrail/K8s log payloads into JSON + SVG
- `POST /stix` — Export correlated entities & relationships as a STIX 2.1 JSON Bundle
- `POST /benchmark` — Run the 6-campaign precision/recall evaluation suite
