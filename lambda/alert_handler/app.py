"""Publish security-relevant CloudTrail events to SNS."""
import json
import logging
import os
from datetime import datetime, timezone

import boto3

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)
sns = boto3.client("sns")
TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


def _detail(event):
    detail = event.get("detail", {})
    request = detail.get("requestParameters") or {}
    response = detail.get("responseElements") or {}
    identity = detail.get("userIdentity") or {}
    principal = identity.get("arn") or identity.get("principalId") or "unknown"
    resource = (
        request.get("bucketName")
        or request.get("groupId")
        or request.get("securityGroupId")
        or "not-present-in-event"
    )
    return {
        "event_name": detail.get("eventName", "unknown"),
        "event_time": detail.get("eventTime") or event.get("time") or datetime.now(timezone.utc).isoformat(),
        "aws_region": detail.get("awsRegion") or event.get("region", "unknown"),
        "account": detail.get("recipientAccountId") or event.get("account", "unknown"),
        "principal": principal,
        "source_ip": detail.get("sourceIPAddress", "unknown"),
        "user_agent": detail.get("userAgent", "unknown"),
        "resource": resource,
        "event_id": detail.get("eventID", event.get("id", "unknown")),
        "request_parameters": request,
        "response_elements": response,
    }


def lambda_handler(event, context):
    summary = _detail(event)
    message = {
        "alert_type": "SUSPICIOUS_CLOUD_API_ACTIVITY",
        "severity": "HIGH",
        "summary": summary,
        "recommended_action": "Validate the actor and resource; follow docs/incident_response_runbook.md.",
    }
    LOG.warning("Security event detected: %s", json.dumps(message, default=str))
    sns.publish(
        TopicArn=TOPIC_ARN,
        Subject=f"AWS security alert: {summary['event_name']}"[:100],
        Message=json.dumps(message, indent=2, default=str),
    )
    return {"status": "alert_published", "event_id": summary["event_id"]}
