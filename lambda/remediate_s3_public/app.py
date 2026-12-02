
"""Contain S3 bucket public-access misconfiguration."""
import json
import logging
import os

import boto3
from botocore.exceptions import ClientError

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

s3 = boto3.client("s3")

# Only the designated lab bucket can be remediated.
LAB_BUCKET_NAME = os.environ.get("LAB_BUCKET_NAME")


def _bucket_name(event):
    detail = event.get("detail", {})
    params = detail.get("requestParameters") or {}
    bucket = params.get("bucketName")

    if not bucket:
        raise ValueError(
            "CloudTrail event does not contain requestParameters.bucketName"
        )

    return bucket


def lambda_handler(event, context):
    if not LAB_BUCKET_NAME:
        raise RuntimeError("LAB_BUCKET_NAME environment variable is not configured")

    bucket = _bucket_name(event)

    # Fail closed: never modify a bucket outside this project lab.
    if bucket != LAB_BUCKET_NAME:
        LOG.warning(
            "Skipping remediation: bucket %s is outside the approved lab scope.",
            bucket,
        )
        return {
            "status": "skipped",
            "reason": "bucket_outside_lab_scope",
            "bucket": bucket,
        }

    LOG.warning(
        "Starting S3 public-access containment for lab bucket=%s", bucket
    )

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    policy_removed = False

    try:
        s3.delete_bucket_policy(Bucket=bucket)
        policy_removed = True
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchBucket":
            raise
        if code != "NoSuchBucketPolicy":
            raise

    acl_reset = False

    try:
        s3.put_bucket_acl(Bucket=bucket, ACL="private")
        acl_reset = True
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchBucket":
            raise
        if code != "AccessControlListNotSupported":
            raise

        LOG.info(
            "ACLs are disabled by Object Ownership; no ACL reset required."
        )

    result = {
        "status": "contained",
        "bucket": bucket,
        "public_access_block_enabled": True,
        "bucket_policy_delete_requested": policy_removed,
        "bucket_acl_reset": acl_reset,
    }

    LOG.warning("S3 containment result: %s", json.dumps(result))
    return result
