"""Multi-source security log parsers for Nginx, Linux auth.log, AWS CloudTrail, and Kubernetes Audit."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from attack_graph.models import EntityType, LogSource, NormalizedEvent

NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/\S+)?"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
)

AUTH_SSH_FAIL_RE = re.compile(
    r"^(?P<ts>[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+Failed\s+(?:password|publickey)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
AUTH_SSH_OK_RE = re.compile(
    r"^(?P<ts>[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+Accepted\s+(?:password|publickey)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
AUTH_SUDO_RE = re.compile(
    r"^(?P<ts>[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+(?P<host>\S+)\s+sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.+)$"
)


def classify_ip_entity(ip_str: str) -> EntityType:
    cleaned = ip_str.strip()
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        if ip_obj.is_private or ip_obj.is_loopback:
            return EntityType.INTERNAL_IP
    except ValueError:
        pass
    return EntityType.EXTERNAL_IP


def _normalize_ts(raw_ts: str, default_year: int = 2026) -> str:
    txt = raw_ts.strip()
    # 1. Nginx: 06/Dec/2026:10:02:14 +0000
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            dt = datetime.strptime(txt, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    # 2. ISO with microseconds
    try:
        dt = datetime.fromisoformat(txt.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass
    # 3. Syslog "Dec  6 10:05:11"
    try:
        dt = datetime.strptime(f"{default_year} {txt}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return txt


def parse_nginx_lines(lines: list[str], start_seq: int = 1) -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    seq = start_seq
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        m = NGINX_RE.match(line)
        if not m:
            continue
        ip = m.group("ip")
        ts = _normalize_ts(m.group("ts"))
        method = m.group("method")
        req_path = m.group("path")
        status = int(m.group("status"))
        events.append(
            NormalizedEvent(
                event_id=f"NGX-{seq:04d}",
                timestamp_utc=ts,
                source=LogSource.NGINX,
                actor=f"ip:{ip}",
                actor_type=classify_ip_entity(ip),
                target=f"web:{req_path.split('?')[0]}",
                target_type=EntityType.WEB_ENDPOINT,
                action=f"HTTP_{method}_{status}",
                outcome="success" if status < 400 else "failure",
                src_ip=ip,
                summary=f"{method} {req_path} -> HTTP {status}",
                metadata={"status_code": status, "full_path": req_path, "method": method},
            )
        )
        seq += 1
    return events


def parse_auth_lines(lines: list[str], start_seq: int = 1) -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    seq = start_seq
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if m := AUTH_SSH_FAIL_RE.match(line):
            ip = m.group("ip")
            events.append(
                NormalizedEvent(
                    event_id=f"AUTH-{seq:04d}",
                    timestamp_utc=_normalize_ts(m.group("ts")),
                    source=LogSource.AUTH_LOG,
                    actor=f"ip:{ip}",
                    actor_type=classify_ip_entity(ip),
                    target=f"user:{m.group('user')}@{m.group('host')}",
                    target_type=EntityType.LINUX_USER,
                    action="SSH_LOGIN_FAILED",
                    outcome="failure",
                    src_ip=ip,
                    summary=f"Failed SSH login for {m.group('user')} on {m.group('host')}",
                    metadata={"host": m.group("host"), "linux_user": m.group("user")},
                )
            )
            seq += 1
        elif m := AUTH_SSH_OK_RE.match(line):
            ip = m.group("ip")
            events.append(
                NormalizedEvent(
                    event_id=f"AUTH-{seq:04d}",
                    timestamp_utc=_normalize_ts(m.group("ts")),
                    source=LogSource.AUTH_LOG,
                    actor=f"ip:{ip}",
                    actor_type=classify_ip_entity(ip),
                    target=f"user:{m.group('user')}@{m.group('host')}",
                    target_type=EntityType.LINUX_USER,
                    action="SSH_LOGIN_ACCEPTED",
                    outcome="success",
                    src_ip=ip,
                    summary=f"Accepted SSH login for {m.group('user')} on {m.group('host')}",
                    metadata={"host": m.group("host"), "linux_user": m.group("user")},
                )
            )
            seq += 1
        elif m := AUTH_SUDO_RE.match(line):
            cmd = m.group("cmd").strip()
            events.append(
                NormalizedEvent(
                    event_id=f"AUTH-{seq:04d}",
                    timestamp_utc=_normalize_ts(m.group("ts")),
                    source=LogSource.AUTH_LOG,
                    actor=f"user:{m.group('user')}@{m.group('host')}",
                    actor_type=EntityType.LINUX_USER,
                    target=f"host:{m.group('host')}",
                    target_type=EntityType.HOST,
                    action="SUDO_EXEC",
                    outcome="success",
                    summary=f"sudo on {m.group('host')}: {cmd}",
                    metadata={"host": m.group("host"), "command": cmd, "linux_user": m.group("user")},
                )
            )
            seq += 1
    return events


def parse_cloudtrail_text(raw_text: str, start_seq: int = 1) -> list[NormalizedEvent]:
    records: list[dict] = []
    stripped = raw_text.strip()
    if not stripped:
        return []
    if stripped.startswith("{") and "\n" not in stripped.strip():
        obj = json.loads(stripped)
        records = obj.get("Records", [obj])
    else:
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                records = obj.get("Records", [obj])
            elif isinstance(obj, list):
                records = obj
        except json.JSONDecodeError:
            for line in stripped.splitlines():
                ln = line.strip()
                if not ln:
                    continue
                try:
                    item = json.loads(ln)
                    if "Records" in item and isinstance(item["Records"], list):
                        records.extend(item["Records"])
                    else:
                        records.append(item)
                except json.JSONDecodeError:
                    continue

    events: list[NormalizedEvent] = []
    seq = start_seq
    for rec in records:
        if not isinstance(rec, dict) or "eventName" not in rec:
            continue
        ts = _normalize_ts(str(rec.get("eventTime", "")))
        ev_name = str(rec.get("eventName", "UnknownAPI"))
        src_ip = str(rec.get("sourceIPAddress", "")).strip() or None
        user_id = rec.get("userIdentity", {}) or {}
        principal = str(
            user_id.get("arn")
            or user_id.get("userName")
            or user_id.get("sessionContext", {}).get("sessionIssuer", {}).get("arn")
            or "iam:unknown"
        )
        # Normalize IAM short label
        actor_label = f"iam:{principal.split('/')[-1]}"
        req_params = rec.get("requestParameters", {}) or {}
        target_res = (
            req_params.get("secretId")
            or req_params.get("bucketName")
            or req_params.get("roleArn")
            or req_params.get("policyArn")
            or req_params.get("userName")
            or rec.get("eventSource", "aws")
        )
        target_str = str(target_res)
        if ev_name in {"GetObject", "PutObject", "ListObjects", "GetSecretValue"} or "secret" in target_str.lower() or "bucket" in str(req_params).lower():
            t_type = EntityType.DATA_STORE
            t_node = f"data:{target_str.split('/')[-1]}"
        else:
            t_type = EntityType.IAM_IDENTITY
            t_node = f"iam:{target_str.split('/')[-1]}"

        outcome = "failure" if rec.get("errorCode") else "success"
        events.append(
            NormalizedEvent(
                event_id=f"CT-{seq:04d}",
                timestamp_utc=ts,
                source=LogSource.CLOUDTRAIL,
                actor=actor_label,
                actor_type=EntityType.IAM_IDENTITY,
                target=t_node,
                target_type=t_type,
                action=f"AWS_{ev_name}",
                outcome=outcome,
                src_ip=src_ip,
                summary=f"{actor_label} called {ev_name} on {t_node} from {src_ip or 'internal'}",
                metadata={"event_name": ev_name, "request_params": req_params, "error_code": rec.get("errorCode")},
            )
        )
        seq += 1
    return events


def parse_k8s_audit_text(raw_text: str, start_seq: int = 1) -> list[NormalizedEvent]:
    records: list[dict] = []
    stripped = raw_text.strip()
    if not stripped:
        return []
    try:
        loaded = json.loads(stripped)
        if isinstance(loaded, dict):
            records = loaded["items"] if isinstance(loaded.get("items"), list) else [loaded]
        elif isinstance(loaded, list):
            records = loaded
    except json.JSONDecodeError:
        for ln in stripped.splitlines():
            s = ln.strip()
            if s:
                try:
                    records.append(json.loads(s))
                except json.JSONDecodeError:
                    continue

    events: list[NormalizedEvent] = []
    seq = start_seq
    for rec in records:
        if not isinstance(rec, dict) or "verb" not in rec:
            continue
        ts = _normalize_ts(str(rec.get("requestReceivedTimestamp") or rec.get("stageTimestamp") or ""))
        verb = str(rec.get("verb", "")).lower()
        user_info = rec.get("user", {}) or {}
        uname = str(user_info.get("username", "system:anonymous"))
        sa_short = uname.split(":")[-1]
        actor_node = f"k8s_sa:{sa_short}"

        obj_ref = rec.get("objectRef", {}) or {}
        res = str(obj_ref.get("resource", "pods"))
        subres = str(obj_ref.get("subresource", ""))
        ns = str(obj_ref.get("namespace", "default"))
        name = str(obj_ref.get("name", "*"))
        target_label = f"k8s:{ns}/{res}{('/' + subres) if subres else ''}:{name}"

        t_type = EntityType.DATA_STORE if res == "secrets" else EntityType.K8S_RESOURCE
        src_ips = rec.get("sourceIPs") or []
        src_ip = str(src_ips[0]) if src_ips else None
        code = int((rec.get("responseStatus") or {}).get("code", 200))
        events.append(
            NormalizedEvent(
                event_id=f"K8S-{seq:04d}",
                timestamp_utc=ts,
                source=LogSource.K8S_AUDIT,
                actor=actor_node,
                actor_type=EntityType.K8S_SA,
                target=target_label,
                target_type=t_type,
                action=f"K8S_{verb}_{res}{('_' + subres) if subres else ''}".upper(),
                outcome="success" if code < 400 else "failure",
                src_ip=src_ip,
                summary=f"{actor_node} executed {verb} on {target_label} ({code})",
                metadata={"verb": verb, "resource": res, "subresource": subres, "namespace": ns, "name": name, "code": code},
            )
        )
        seq += 1
    return events


def parse_raw_logs(
    *,
    nginx_text: str = "",
    auth_text: str = "",
    cloudtrail_text: str = "",
    k8s_text: str = "",
) -> list[NormalizedEvent]:
    all_events: list[NormalizedEvent] = []
    if nginx_text:
        all_events.extend(parse_nginx_lines(nginx_text.splitlines()))
    if auth_text:
        all_events.extend(parse_auth_lines(auth_text.splitlines()))
    if cloudtrail_text:
        all_events.extend(parse_cloudtrail_text(cloudtrail_text))
    if k8s_text:
        all_events.extend(parse_k8s_audit_text(k8s_text))
    all_events.sort(key=lambda e: e.timestamp_utc)
    return all_events


def parse_directory(directory: str | Path) -> list[NormalizedEvent]:
    """Auto-detect and ingest nginx, auth.log, cloudtrail, and k8s audit files in a directory."""
    d = Path(directory)
    nginx_buf, auth_buf, ct_buf, k8s_buf = [], [], [], []
    for p in sorted(d.rglob("*")):
        if not p.is_file():
            continue
        lname = p.name.lower()
        content = p.read_text(encoding="utf-8", errors="ignore")
        if "nginx" in lname or "access" in lname:
            nginx_buf.append(content)
        elif "auth" in lname:
            auth_buf.append(content)
        elif "cloudtrail" in lname or '"eventName"' in content:
            ct_buf.append(content)
        elif "k8s" in lname or "kube" in lname or '"objectRef"' in content:
            k8s_buf.append(content)
    return parse_raw_logs(
        nginx_text="\n".join(nginx_buf),
        auth_text="\n".join(auth_buf),
        cloudtrail_text="\n".join(ct_buf),
        k8s_text="\n".join(k8s_buf),
    )
