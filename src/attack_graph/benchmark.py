"""Multi-campaign cross-source incident reconstruction and benign-noise FPR benchmark."""

from __future__ import annotations

import json
import time

from attack_graph.graph import build_attack_graph
from attack_graph.models import BenchmarkCampaignResult, BenchmarkSummary
from attack_graph.parsers import parse_raw_logs


def _benign_background_logs(nginx_n: int = 30, ct_n: int = 10) -> tuple[str, str, str, str]:
    ngx = "\n".join(
        f'10.0.1.{(i % 5) + 10} - - [06/Dec/2026:09:{i % 60:02d}:00 +0000] "GET /healthz HTTP/1.1" 200 18'
        for i in range(nginx_n)
    )
    auth = "\n".join(
        [
            "Dec  6 09:05:11 web-01 sshd[1201]: Accepted publickey for ci-bot from 10.0.2.50 port 51200 ssh2",
            "Dec  6 09:15:22 web-01 sshd[1205]: Accepted publickey for sre-alice from 10.0.2.51 port 51204 ssh2",
        ]
    )
    ct = "\n".join(
        json.dumps(
            {
                "eventTime": f"2026-12-06T09:{(i % 50) + 5:02d}:00Z",
                "eventSource": "ec2.amazonaws.com",
                "eventName": "DescribeInstances",
                "sourceIPAddress": "10.0.2.50",
                "userIdentity": {"userName": "deploy-bot"},
                "requestParameters": {"region": "us-west-2"},
            }
        )
        for i in range(ct_n)
    )
    k8s = "\n".join(
        [
            json.dumps(
                {
                    "requestReceivedTimestamp": "2026-12-06T09:12:00Z",
                    "verb": "list",
                    "user": {"username": "system:serviceaccount:default:health-probe"},
                    "sourceIPs": ["10.0.2.50"],
                    "objectRef": {"resource": "pods", "namespace": "default", "name": "api"},
                    "responseStatus": {"code": 200},
                }
            )
        ]
    )
    return ngx, auth, ct, k8s


def build_benchmark_campaigns() -> list[dict]:
    """Construct 6 realistic telemetry campaigns (4 multi-stage intrusions + 2 noisy benign baselines)."""
    b_ngx, b_auth, b_ct, b_k8s = _benign_background_logs(35, 10)

    # Campaign 1: Web Recon -> SSH Brute -> Sudo AWS Cred Theft -> CloudTrail AssumeRole -> K8s Exec -> S3 Exfil
    c1_ngx = b_ngx + "\n" + "\n".join([
        '185.220.101.42 - - [06/Dec/2026:10:01:02 +0000] "GET /.env HTTP/1.1" 404 152',
        '185.220.101.42 - - [06/Dec/2026:10:01:05 +0000] "GET /.git/config HTTP/1.1" 403 162',
        '185.220.101.42 - - [06/Dec/2026:10:01:09 +0000] "GET /wp-admin HTTP/1.1" 404 152',
    ])
    c1_auth = b_auth + "\n" + "\n".join([
        "Dec  6 10:03:01 bastion-01 sshd[3100]: Failed password for deploy from 185.220.101.42 port 40011 ssh2",
        "Dec  6 10:03:04 bastion-01 sshd[3101]: Failed password for deploy from 185.220.101.42 port 40012 ssh2",
        "Dec  6 10:03:07 bastion-01 sshd[3102]: Failed password for deploy from 185.220.101.42 port 40013 ssh2",
        "Dec  6 10:03:15 bastion-01 sshd[3103]: Accepted password for deploy from 185.220.101.42 port 40014 ssh2",
        "Dec  6 10:04:02 bastion-01 sudo[3110]: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/cat /home/deploy/.aws/credentials",
    ])
    c1_ct = b_ct + "\n" + "\n".join([
        json.dumps({"eventTime": "2026-12-06T10:06:00Z", "eventSource": "sts.amazonaws.com", "eventName": "AssumeRole", "sourceIPAddress": "185.220.101.42", "userIdentity": {"userName": "ci-deploy"}, "requestParameters": {"roleArn": "arn:aws:iam::123456:role/prod-eks-admin"}}),
        json.dumps({"eventTime": "2026-12-06T10:08:30Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "sourceIPAddress": "185.220.101.42", "userIdentity": {"userName": "prod-eks-admin"}, "requestParameters": {"bucketName": "prod-customer-backups"}}),
    ])
    c1_k8s = b_k8s + "\n" + "\n".join([
        json.dumps({"requestReceivedTimestamp": "2026-12-06T10:07:10Z", "verb": "create", "user": {"username": "system:serviceaccount:prod:deployer"}, "sourceIPs": ["185.220.101.42"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "prod", "name": "auth-api"}, "responseStatus": {"code": 200}}),
        json.dumps({"requestReceivedTimestamp": "2026-12-06T10:07:45Z", "verb": "list", "user": {"username": "system:serviceaccount:prod:deployer"}, "sourceIPs": ["185.220.101.42"], "objectRef": {"resource": "secrets", "namespace": "prod", "name": "db-master"}, "responseStatus": {"code": 200}}),
    ])

    # Campaign 2: SSRF Web Exploit -> IAM GetSecretValue
    c2_ngx = b_ngx + "\n" + '198.51.100.77 - - [06/Dec/2026:11:10:00 +0000] "GET /api/fetch?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1" 200 1120'
    c2_ct = b_ct + "\n" + json.dumps({"eventTime": "2026-12-06T11:12:00Z", "eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "sourceIPAddress": "198.51.100.77", "userIdentity": {"userName": "app-ec2-role"}, "requestParameters": {"secretId": "prod/stripe-api-key"}})

    # Campaign 3: SSH Compromise -> CloudTrail Backdoor Access Key Creation -> S3 Exfil
    c3_auth = b_auth + "\n" + "\n".join([
        "Dec  6 12:01:01 app-02 sshd[4100]: Failed password for ops from 203.0.113.88 port 50001 ssh2",
        "Dec  6 12:01:03 app-02 sshd[4101]: Failed password for ops from 203.0.113.88 port 50002 ssh2",
        "Dec  6 12:01:05 app-02 sshd[4102]: Failed password for ops from 203.0.113.88 port 50003 ssh2",
        "Dec  6 12:01:09 app-02 sshd[4103]: Accepted password for ops from 203.0.113.88 port 50004 ssh2",
    ])
    c3_ct = b_ct + "\n" + "\n".join([
        json.dumps({"eventTime": "2026-12-06T12:03:00Z", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "sourceIPAddress": "203.0.113.88", "userIdentity": {"userName": "ops-admin"}, "requestParameters": {"userName": "backup-svc"}}),
        json.dumps({"eventTime": "2026-12-06T12:05:00Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "sourceIPAddress": "203.0.113.88", "userIdentity": {"userName": "backup-svc"}, "requestParameters": {"bucketName": "prod-finance-ledger"}}),
    ])

    # Campaign 4: K8s ClusterRoleBinding Privilege Escalation + Secret Theft
    c4_k8s = b_k8s + "\n" + "\n".join([
        json.dumps({"requestReceivedTimestamp": "2026-12-06T13:02:00Z", "verb": "create", "user": {"username": "system:serviceaccount:dev:runner"}, "sourceIPs": ["45.33.32.156"], "objectRef": {"resource": "clusterrolebindings", "namespace": "kube-system", "name": "escalated-admin"}, "responseStatus": {"code": 201}}),
        json.dumps({"requestReceivedTimestamp": "2026-12-06T13:03:00Z", "verb": "get", "user": {"username": "system:serviceaccount:dev:runner"}, "sourceIPs": ["45.33.32.156"], "objectRef": {"resource": "secrets", "namespace": "kube-system", "name": "cluster-signing-key"}, "responseStatus": {"code": 200}}),
    ])

    # Campaign 5 & 6: Pure Noisy Benign Production Traffic (zero actual compromise)
    benign_5_ngx, benign_5_auth, benign_5_ct, benign_5_k8s = _benign_background_logs(60, 20)
    benign_6_ngx = benign_5_ngx + '\n10.0.1.99 - - [06/Dec/2026:14:00:00 +0000] "GET /favicon.ico HTTP/1.1" 404 12'

    return [
        {
            "campaign_id": "CAMP-ATK-01-MULTI-CLOUD",
            "expected_compromise": True,
            "expected_stages": ["TA0043 Reconnaissance", "TA0006 Credential Access", "TA0001 Initial Access", "TA0008 Lateral Movement", "TA0002 Execution", "TA0010 Exfiltration"],
            "expected_crown_jewels": ["data:prod-customer-backups", "k8s:prod/secrets:db-master"],
            "logs": {"nginx": c1_ngx, "auth": c1_auth, "cloudtrail": c1_ct, "k8s": c1_k8s},
        },
        {
            "campaign_id": "CAMP-ATK-02-SSRF-SECRET",
            "expected_compromise": True,
            "expected_stages": ["TA0001 Initial Access", "TA0006 Credential Access"],
            "expected_crown_jewels": ["data:stripe-api-key"],
            "logs": {"nginx": c2_ngx, "auth": b_auth, "cloudtrail": c2_ct, "k8s": b_k8s},
        },
        {
            "campaign_id": "CAMP-ATK-03-SSH-IAM-EXFIL",
            "expected_compromise": True,
            "expected_stages": ["TA0006 Credential Access", "TA0001 Initial Access", "TA0004 Privilege Escalation", "TA0010 Exfiltration"],
            "expected_crown_jewels": ["data:prod-finance-ledger"],
            "logs": {"nginx": b_ngx, "auth": c3_auth, "cloudtrail": c3_ct, "k8s": b_k8s},
        },
        {
            "campaign_id": "CAMP-ATK-04-K8S-PRIVESC",
            "expected_compromise": True,
            "expected_stages": ["TA0004 Privilege Escalation", "TA0006 Credential Access"],
            "expected_crown_jewels": ["k8s:kube-system/secrets:cluster-signing-key"],
            "logs": {"nginx": b_ngx, "auth": b_auth, "cloudtrail": b_ct, "k8s": c4_k8s},
        },
        {
            "campaign_id": "CAMP-BEN-01-PROD-BASELINE",
            "expected_compromise": False,
            "expected_stages": [],
            "expected_crown_jewels": [],
            "logs": {"nginx": benign_5_ngx, "auth": benign_5_auth, "cloudtrail": benign_5_ct, "k8s": benign_5_k8s},
        },
        {
            "campaign_id": "CAMP-BEN-02-SINGLE-404",
            "expected_compromise": False,
            "expected_stages": [],
            "expected_crown_jewels": [],
            "logs": {"nginx": benign_6_ngx, "auth": benign_5_auth, "cloudtrail": benign_5_ct, "k8s": benign_5_k8s},
        },
    ]


def run_benchmark() -> BenchmarkSummary:
    campaigns = build_benchmark_campaigns()
    results: list[BenchmarkCampaignResult] = []
    t_total_0 = time.perf_counter()
    total_events = 0

    for camp in campaigns:
        t0 = time.perf_counter()
        events = parse_raw_logs(
            nginx_text=camp["logs"]["nginx"],
            auth_text=camp["logs"]["auth"],
            cloudtrail_text=camp["logs"]["cloudtrail"],
            k8s_text=camp["logs"]["k8s"],
        )
        rep = build_attack_graph(events, campaign_name=camp["campaign_id"])
        lat = (time.perf_counter() - t0) * 1000
        total_events += len(events)

        exp_stages = set(camp["expected_stages"])
        det_stages = set(rep.tactics_observed)
        stage_rec = len(exp_stages & det_stages) / len(exp_stages) if exp_stages else (1.0 if not rep.compromise_detected else 0.0)
        cj_ok = all(cj in rep.crown_jewels_reached for cj in camp["expected_crown_jewels"])
        passed = (rep.compromise_detected == camp["expected_compromise"]) and stage_rec == 1.0 and cj_ok

        results.append(
            BenchmarkCampaignResult(
                campaign_id=camp["campaign_id"],
                expected_compromise=camp["expected_compromise"],
                detected_compromise=rep.compromise_detected,
                expected_stages=camp["expected_stages"],
                detected_tactics=rep.tactics_observed,
                expected_crown_jewels=camp["expected_crown_jewels"],
                detected_crown_jewels=rep.crown_jewels_reached,
                stage_recall=round(stage_rec, 4),
                passed=passed,
                events_processed=len(events),
                latency_ms=round(lat, 3),
            )
        )

    total_sec = max(time.perf_counter() - t_total_0, 1e-6)
    atks = [r for r in results if r.expected_compromise]
    bens = [r for r in results if not r.expected_compromise]
    tp = sum(1 for r in atks if r.detected_compromise)
    fp = sum(1 for r in bens if r.detected_compromise)

    recall = tp / len(atks) if atks else 1.0
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    fpr = fp / len(bens) if bens else 0.0
    avg_stage_rec = sum(r.stage_recall for r in atks) / len(atks) if atks else 1.0

    return BenchmarkSummary(
        total_campaigns=len(results),
        attack_campaigns=len(atks),
        benign_campaigns=len(bens),
        campaign_recall=round(recall, 4),
        campaign_precision=round(precision, 4),
        false_positive_rate=round(fpr, 4),
        avg_stage_recall=round(avg_stage_rec, 4),
        total_events_processed=total_events,
        throughput_events_per_sec=round(total_events / total_sec, 1),
        campaigns=results,
    )


def format_benchmark_markdown(summary: BenchmarkSummary) -> str:
    lines = [
        "# Multi-Cloud Attack-Graph Reconstruction Benchmark",
        "",
        f"- **Campaigns:** {summary.total_campaigns} ({summary.attack_campaigns} attack campaigns, {summary.benign_campaigns} noisy benign baselines)",
        f"- **Campaign Recall:** {summary.campaign_recall*100:.1f}% | **Precision:** {summary.campaign_precision*100:.1f}% | **Benign FPR:** {summary.false_positive_rate*100:.1f}%",
        f"- **Average Kill-Chain Stage Recall:** {summary.avg_stage_recall*100:.1f}%",
        f"- **Throughput:** {summary.total_events_processed} heterogeneous events at {summary.throughput_events_per_sec:,.0f} events/sec",
        "",
        "| Campaign | Compromise Expected / Detected | Stage Recall | Crown Jewels Reached | Result |",
        "| --- | --- | --- | --- | --- |",
    ]
    for c in summary.campaigns:
        lines.append(
            f"| `{c.campaign_id}` | `{c.expected_compromise}` / `{c.detected_compromise}` | "
            f"{c.stage_recall*100:.0f}% | {', '.join(f'`{x}`' for x in c.detected_crown_jewels) or 'None'} | "
            f"**{'PASS' if c.passed else 'FAIL'}** |"
        )
    return "\n".join(lines)
