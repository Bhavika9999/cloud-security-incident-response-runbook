
"""Revoke internet-wide IPv4/IPv6 ingress CIDRs from the approved lab security group."""
import json
import logging
import os

import boto3

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

ec2 = boto3.client("ec2")

# Only the designated lab security group can be remediated.
LAB_SECURITY_GROUP_ID = os.environ.get("LAB_SECURITY_GROUP_ID")


def _group_id(event):
    params = event.get("detail", {}).get("requestParameters") or {}
    group_id = params.get("groupId") or params.get("securityGroupId")

    if not group_id:
        raise ValueError("CloudTrail event does not contain a security group ID")

    return group_id


def _public_ingress_ranges(permission):
    """Return only internet-wide IPv4 and IPv6 CIDR entries."""
    ipv4 = [
        item for item in permission.get("IpRanges", [])
        if item.get("CidrIp") == "0.0.0.0/0"
    ]

    ipv6 = [
        item for item in permission.get("Ipv6Ranges", [])
        if item.get("CidrIpv6") == "::/0"
    ]

    return ipv4, ipv6


def lambda_handler(event, context):
    if not LAB_SECURITY_GROUP_ID:
        raise RuntimeError(
            "LAB_SECURITY_GROUP_ID environment variable is not configured"
        )

    group_id = _group_id(event)

    # Fail closed: never modify a security group outside the approved lab.
    if group_id != LAB_SECURITY_GROUP_ID:
        LOG.warning(
            "Skipping security group outside lab scope: %s", group_id
        )
        return {
            "status": "skipped",
            "reason": "security_group_outside_lab_scope"
        }

    response = ec2.describe_security_groups(GroupIds=[group_id])
    groups = response.get("SecurityGroups", [])

    if not groups:
        raise ValueError(f"Security group not found: {group_id}")

    revoked = []

    for permission in groups[0].get("IpPermissions", []):
        ipv4, ipv6 = _public_ingress_ranges(permission)

        if not ipv4 and not ipv6:
            continue

        revoke_permission = {
            key: permission[key]
            for key in ("IpProtocol", "FromPort", "ToPort")
            if key in permission
        }

        if ipv4:
            revoke_permission["IpRanges"] = ipv4

        if ipv6:
            revoke_permission["Ipv6Ranges"] = ipv6

        ec2.revoke_security_group_ingress(
            GroupId=group_id,
            IpPermissions=[revoke_permission],
        )

        revoked.append(revoke_permission)

    result = {
        "status": "remediated",
        "security_group_id": group_id,
        "revoked_permission_count": len(revoked),
        "revoked_permissions": revoked,
    }

    LOG.warning(
        "Security-group remediation result: %s",
        json.dumps(result, default=str),
    )

    return result
