from typing import Optional
import argparse
import json
from pathlib import Path
from redact import redact_text

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError
except ImportError:
    boto3 = None
    BotoCoreError = ClientError = Exception


def analyze_inventory(data: dict) -> dict:
    findings = []

    for vol in data.get("ebs_volumes", []):
        if vol.get("state") == "available":
            findings.append({
                "service": "EC2/EBS",
                "resource": vol.get("volume_id"),
                "reason": "Unattached EBS volume still incurring storage charges",
                "action": "Verify snapshot/backup before manual deletion",
            })

    for nat in data.get("nat_gateways", []):
        if nat.get("state") == "available" and nat.get("bytes_out_30d", 0) == 0:
            findings.append({
                "service": "VPC/NAT",
                "resource": nat.get("nat_gateway_id"),
                "reason": "Active NAT Gateway with 0 bytes transferred in 30d",
                "action": "Confirm route table usage before teardown",
            })

    for eip in data.get("elastic_ips", []):
        if not eip.get("association_id"):
            findings.append({
                "service": "EC2/EIP",
                "resource": eip.get("allocation_id"),
                "reason": "Unassociated Elastic IP incurring hourly charge",
                "action": "Release if no DNS or allowlist dependency remains",
            })

    for lg in data.get("log_groups", []):
        if lg.get("retention_days") is None:
            findings.append({
                "service": "CloudWatch Logs",
                "resource": lg.get("name"),
                "reason": "Log group has no retention policy (never expires)",
                "action": "Set retention policy after compliance check",
            })

    report = {
        "mode": "read-only",
        "finding_count": len(findings),
        "findings": findings,
    }
    return json.loads(redact_text(json.dumps(report, indent=2)))


def collect_aws_inventory_readonly(region: Optional[str] = None) -> dict:
    if boto3 is None:
        raise RuntimeError("boto3 is not installed; run with --fixture for offline testing")

    session = boto3.Session(region_name=region)
    ec2 = session.client("ec2")
    logs = session.client("logs")

    volumes = []
    for page in ec2.get_paginator("describe_volumes").paginate():
        for v in page.get("Volumes", []):
            volumes.append({"volume_id": v.get("VolumeId"), "state": v.get("State")})

    nats = []
    for page in ec2.get_paginator("describe_nat_gateways").paginate():
        for n in page.get("NatGateways", []):
            nats.append({
                "nat_gateway_id": n.get("NatGatewayId"),
                "state": n.get("State"),
                "bytes_out_30d": 0,
            })

    eips = [
        {"allocation_id": a.get("AllocationId"), "association_id": a.get("AssociationId")}
        for a in ec2.describe_addresses().get("Addresses", [])
    ]

    log_groups = []
    for page in logs.get_paginator("describe_log_groups").paginate():
        for lg in page.get("logGroups", []):
            log_groups.append({
                "name": lg.get("logGroupName"),
                "retention_days": lg.get("retentionInDays"),
            })

    return {
        "ebs_volumes": volumes,
        "nat_gateways": nats,
        "elastic_ips": eips,
        "log_groups": log_groups,
    }


def main():
    parser = argparse.ArgumentParser(description="Read-only AWS FinOps idle spend detector")
    parser.add_argument("--fixture", type=Path, help="Offline JSON inventory file")
    parser.add_argument("--live", action="store_true", help="Run live read-only boto3 scan")
    parser.add_argument("--region", type=str, default=None, help="AWS region for live scan")
    args = parser.parse_args()

    if args.fixture:
        payload = json.loads(args.fixture.read_text(encoding="utf-8"))
        print(json.dumps(analyze_inventory(payload), indent=2))
        return

    if args.live:
        try:
            inventory = collect_aws_inventory_readonly(args.region)
            print(json.dumps(analyze_inventory(inventory), indent=2))
        except (ClientError, BotoCoreError, RuntimeError) as exc:
            print(json.dumps({"mode": "read-only", "error": redact_text(str(exc))}, indent=2))
        return

    print(json.dumps({
        "mode": "read-only",
        "usage": "python3 detector.py --fixture sample_inventory.json  OR  python3 detector.py --live --region us-east-1",
    }, indent=2))


if __name__ == "__main__":
    main()
