"""Tests for Nginx, auth.log, CloudTrail, Kubernetes Audit parsers and MITRE correlation."""

from attack_graph.correlator import correlate_events
from attack_graph.models import LogSource, Severity
from attack_graph.parsers import parse_raw_logs


def test_parse_and_suppress_benign_noise() -> None:
    nginx = "\n".join([
        '10.0.1.10 - - [06/Dec/2026:09:00:00 +0000] "GET /healthz HTTP/1.1" 200 18',
        '10.0.1.99 - - [06/Dec/2026:09:05:00 +0000] "GET /favicon.ico HTTP/1.1" 404 12',
    ])
    auth = "Dec  6 09:05:11 web-01 sshd[1201]: Accepted publickey for ci-bot from 10.0.2.50 port 51200 ssh2"
    ct = '{"eventTime": "2026-12-06T09:10:00Z", "eventSource": "ec2.amazonaws.com", "eventName": "DescribeInstances", "sourceIPAddress": "10.0.2.50", "userIdentity": {"userName": "deploy-bot"}}'
    k8s = '{"requestReceivedTimestamp": "2026-12-06T09:12:00Z", "verb": "list", "user": {"username": "system:serviceaccount:default:health-probe"}, "sourceIPs": ["10.0.2.50"], "objectRef": {"resource": "pods", "namespace": "default", "name": "api"}, "responseStatus": {"code": 200}}'

    events = parse_raw_logs(nginx_text=nginx, auth_text=auth, cloudtrail_text=ct, k8s_text=k8s)
    assert len(events) == 5
    correlated = correlate_events(events)
    assert all(not e.suspicious for e in correlated)


def test_cross_source_pivot_correlation() -> None:
    nginx = '185.220.101.42 - - [06/Dec/2026:10:01:02 +0000] "GET /.env HTTP/1.1" 404 152'
    auth = "\n".join([
        "Dec  6 10:03:01 bastion-01 sshd[3100]: Failed password for deploy from 185.220.101.42 port 40011 ssh2",
        "Dec  6 10:03:04 bastion-01 sshd[3101]: Failed password for deploy from 185.220.101.42 port 40012 ssh2",
        "Dec  6 10:03:07 bastion-01 sshd[3102]: Failed password for deploy from 185.220.101.42 port 40013 ssh2",
        "Dec  6 10:03:15 bastion-01 sshd[3103]: Accepted password for deploy from 185.220.101.42 port 40014 ssh2",
        "Dec  6 10:04:02 bastion-01 sudo[3110]: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/cat /home/deploy/.aws/credentials",
    ])
    ct = '{"eventTime": "2026-12-06T10:06:00Z", "eventSource": "sts.amazonaws.com", "eventName": "AssumeRole", "sourceIPAddress": "185.220.101.42", "userIdentity": {"userName": "ci-deploy"}, "requestParameters": {"roleArn": "arn:aws:iam::123:role/prod-eks-admin"}}'

    events = parse_raw_logs(nginx_text=nginx, auth_text=auth, cloudtrail_text=ct)
    corr = correlate_events(events)
    sus = [e for e in corr if e.suspicious]
    assert len(sus) == 7
    assert any(e.source == LogSource.CLOUDTRAIL and e.tactic == "TA0008 Lateral Movement" for e in sus)
    assert any(e.severity == Severity.CRITICAL for e in sus)
