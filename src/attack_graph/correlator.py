"""Cross-source MITRE ATT&CK enrichment, noise filtering, and identity-pivot correlation."""

from __future__ import annotations

import re
from collections import Counter

from attack_graph.models import EntityType, LogSource, NormalizedEvent, Severity

SENSITIVE_WEB_RE = re.compile(
    r"(?:/\.env|/\.git/config|/wp-admin|/etc/passwd|\.\./\.\./|169\.254\.169\.254|cmd=|shell\.php)",
    re.I,
)
SENSITIVE_SUDO_RE = re.compile(
    r"(?:/etc/shadow|\.aws/credentials|\.ssh/id_rsa|curl\s+.*\||bash\s+-c|cat\s+/root/|chmod\s+\+s)",
    re.I,
)
SENSITIVE_DATA_RE = re.compile(
    r"(?:prod|secret|customer|backup|credential|key|token|ssn|finance)",
    re.I,
)


def correlate_events(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    """Score severity, tag MITRE tactics/techniques, filter routine noise, and link identity pivots."""
    enriched = [e.model_copy(deep=True) for e in events]

    # Count per-IP probes & SSH brute-force bursts across the full stream
    web_4xx_by_ip: Counter[str] = Counter()
    ssh_fail_by_ip: Counter[str] = Counter()
    ssh_success_ips: set[str] = set()
    compromised_ips: set[str] = set()
    compromised_hosts: set[str] = set()
    compromised_iam: set[str] = set()

    for ev in enriched:
        if ev.source == LogSource.NGINX and ev.src_ip:
            status = int(ev.metadata.get("status_code", 200))
            if status in (401, 403, 404):
                web_4xx_by_ip[ev.src_ip] += 1
        elif ev.source == LogSource.AUTH_LOG and ev.src_ip:
            if ev.action == "SSH_LOGIN_FAILED":
                ssh_fail_by_ip[ev.src_ip] += 1
            elif ev.action == "SSH_LOGIN_ACCEPTED":
                ssh_success_ips.add(ev.src_ip)
                if ssh_fail_by_ip[ev.src_ip] >= 3:
                    compromised_ips.add(ev.src_ip)
                    compromised_hosts.add(str(ev.metadata.get("host", "")))

    # Also mark IPs sending explicit exploit/SSRF probes on Nginx
    for ev in enriched:
        if ev.source == LogSource.NGINX and ev.src_ip:
            full_path = str(ev.metadata.get("full_path", ""))
            status = int(ev.metadata.get("status_code", 200))
            if SENSITIVE_WEB_RE.search(full_path) and status < 400:
                compromised_ips.add(ev.src_ip)

    # First pass: rule-based MITRE enrichment + track compromised IAM/hosts
    for ev in enriched:
        if ev.source == LogSource.NGINX:
            full_path = str(ev.metadata.get("full_path", ""))
            status = int(ev.metadata.get("status_code", 200))
            is_probe = bool(SENSITIVE_WEB_RE.search(full_path))
            is_burst = ev.src_ip is not None and web_4xx_by_ip[ev.src_ip] >= 3 and status in (401, 403, 404)

            if is_probe and status < 400:
                ev.suspicious = True
                ev.severity = Severity.HIGH
                ev.tactic = "TA0001 Initial Access"
                ev.technique_id = "T1190"
                ev.risk_score = 0.85
            elif is_probe or is_burst:
                ev.suspicious = True
                ev.severity = Severity.MEDIUM
                ev.tactic = "TA0043 Reconnaissance"
                ev.technique_id = "T1595"
                ev.risk_score = 0.45

        elif ev.source == LogSource.AUTH_LOG:
            if ev.action == "SSH_LOGIN_FAILED" and ev.src_ip and ssh_fail_by_ip[ev.src_ip] >= 3:
                ev.suspicious = True
                ev.severity = Severity.MEDIUM
                ev.tactic = "TA0006 Credential Access"
                ev.technique_id = "T1110"
                ev.risk_score = 0.55
            elif ev.action == "SSH_LOGIN_ACCEPTED":
                host = str(ev.metadata.get("host", ""))
                if (ev.src_ip and (ssh_fail_by_ip[ev.src_ip] >= 3 or ev.src_ip in compromised_ips)) or ev.actor_type == EntityType.EXTERNAL_IP:
                    ev.suspicious = True
                    ev.severity = Severity.HIGH
                    ev.tactic = "TA0001 Initial Access"
                    ev.technique_id = "T1078"
                    ev.risk_score = 0.80
                    compromised_hosts.add(host)
                    if ev.src_ip:
                        compromised_ips.add(ev.src_ip)
            elif ev.action == "SUDO_EXEC":
                cmd = str(ev.metadata.get("command", ""))
                host = str(ev.metadata.get("host", ""))
                if SENSITIVE_SUDO_RE.search(cmd) or host in compromised_hosts:
                    ev.suspicious = True
                    ev.severity = Severity.CRITICAL if SENSITIVE_SUDO_RE.search(cmd) else Severity.HIGH
                    ev.tactic = "TA0006 Credential Access" if ("credentials" in cmd or "shadow" in cmd or "id_rsa" in cmd) else "TA0004 Privilege Escalation"
                    ev.technique_id = "T1552" if ("credentials" in cmd or "id_rsa" in cmd) else "T1548"
                    ev.risk_score = 0.90
                    compromised_hosts.add(host)

        elif ev.source == LogSource.CLOUDTRAIL:
            ev_name = str(ev.metadata.get("event_name", ""))
            from_suspicious_ip = ev.src_ip in compromised_ips if ev.src_ip else False

            if ev_name in {"AttachUserPolicy", "PutUserPolicy", "CreateAccessKey"}:
                ev.suspicious = True
                ev.severity = Severity.CRITICAL
                ev.tactic = "TA0004 Privilege Escalation"
                ev.technique_id = "T1098"
                ev.risk_score = 0.92
                compromised_iam.add(ev.actor)
            elif ev_name in {"GetSecretValue", "GetObject"} and (
                SENSITIVE_DATA_RE.search(ev.target) or from_suspicious_ip or ev.actor in compromised_iam
            ):
                ev.suspicious = True
                ev.severity = Severity.CRITICAL
                ev.tactic = "TA0010 Exfiltration" if ev_name == "GetObject" else "TA0006 Credential Access"
                ev.technique_id = "T1530" if ev_name == "GetObject" else "T1552"
                ev.risk_score = 0.95
                compromised_iam.add(ev.actor)
            elif ev_name == "AssumeRole" and (from_suspicious_ip or ev.actor in compromised_iam or bool(compromised_hosts)):
                # Only treat AssumeRole as suspicious if chained with an external/compromised actor or target anomaly
                if from_suspicious_ip or ev.actor in compromised_iam or (ev.src_ip and not ev.src_ip.startswith("10.")):
                    ev.suspicious = True
                    ev.severity = Severity.HIGH
                    ev.tactic = "TA0008 Lateral Movement"
                    ev.technique_id = "T1550"
                    ev.risk_score = 0.82
                    compromised_iam.add(ev.actor)
                    compromised_iam.add(ev.target)

        elif ev.source == LogSource.K8S_AUDIT:
            verb = str(ev.metadata.get("verb", ""))
            res = str(ev.metadata.get("resource", ""))
            subres = str(ev.metadata.get("subresource", ""))
            if res == "clusterrolebindings" and verb in {"create", "patch", "update"}:
                ev.suspicious = True
                ev.severity = Severity.CRITICAL
                ev.tactic = "TA0004 Privilege Escalation"
                ev.technique_id = "T1078"
                ev.risk_score = 0.94
            elif res == "pods" and subres == "exec":
                ev.suspicious = True
                ev.severity = Severity.HIGH
                ev.tactic = "TA0002 Execution"
                ev.technique_id = "T1609"
                ev.risk_score = 0.86
            elif res == "secrets" and verb in {"get", "list"}:
                ev.suspicious = True
                ev.severity = Severity.CRITICAL
                ev.tactic = "TA0006 Credential Access"
                ev.technique_id = "T1552"
                ev.risk_score = 0.92

    return enriched
