
# Architecture and Design

## 1. Project Overview

The Cloud Security Incident Response Runbook with Automated Alerting is designed to monitor selected AWS API activities, generate security alerts, and demonstrate automated containment through restricted Lambda remediation functions.

The project uses AWS CloudTrail, Amazon EventBridge, AWS Lambda, Amazon SNS, Amazon S3, Amazon EC2, and Amazon CloudWatch.

## 2. Event Flow

```text
AWS API Activity
       |
       v
AWS CloudTrail
       |
       v
Amazon EventBridge Rules
       |
       |-----------------------------|
       v                             v
Alert Lambda                 Remediation Lambda
       |                             |
       v                             |------> S3 Remediation
Amazon SNS                    |        |
       |                      |        |------> Security Group Remediation
       v                      |
Email Notifications           |
                              v
                       CloudWatch Logs

All Lambda functions --> CloudWatch Logs
```

## 3. AWS Components

| Component | Responsibility |
|---|---|
| AWS CloudTrail | Records supported AWS API activity |
| Amazon EventBridge | Matches configured CloudTrail event patterns |
| Alert Lambda | Processes matching events and prepares notifications |
| Amazon SNS | Distributes security alert notifications |
| S3 Remediation Lambda | Applies protective settings to the approved lab bucket |
| Security Group Remediation Lambda | Identifies internet-wide ingress entries in the approved lab Security Group |
| Amazon S3 | Provides the lab bucket resource |
| Amazon EC2 | Provides the lab Security Group resource |
| Amazon CloudWatch | Stores Lambda execution logs |

## 4. Event Coverage

### S3 Events

The configured EventBridge pattern monitors selected S3 API activities:

- `PutBucketPolicy`
- `PutBucketAcl`
- `PutPublicAccessBlock`

Matching events can trigger the alert and S3 remediation workflows.

### EC2 Events

The configured EventBridge pattern monitors:

- `AuthorizeSecurityGroupIngress`

Matching events can trigger the alert and Security Group remediation workflows.

Event coverage is limited to the event names configured in the CloudFormation template. It does not represent complete detection of every possible S3 or EC2 security change.

## 5. Security Design Decisions

### S3 Protection

- All four bucket-level S3 Block Public Access controls are enabled in the lab template.
- Bucket ownership controls use `BucketOwnerEnforced`.
- Bucket versioning is enabled.
- No public bucket policy or public ACL is intentionally created.
- The S3 remediation function checks the configured lab bucket name before making changes.
- The remediation function enables all four Block Public Access controls and attempts to remove the bucket policy and reset the ACL where supported.

Removing a bucket policy can interrupt legitimate application access. Production implementations should include policy review, approval, and recovery procedures.

### Security Group Protection

- The lab Security Group starts without ingress rules.
- The remediation function checks the configured lab Security Group ID.
- Only internet-wide IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) CIDR entries are selected.
- Other CIDR entries are preserved in the remediation request.
- Security Group changes outside the configured lab scope are skipped.

### IAM Security

- Each Lambda function has a separate execution role.
- S3 remediation permissions are restricted to the designated lab bucket where supported.
- Security Group remediation permissions are scoped to the designated lab Security Group for modification operations.
- Read-only Security Group description permission is separately configured.
- Production deployments require an independent IAM least-privilege review.

## 6. Logging and Monitoring

Amazon CloudWatch Logs records Lambda execution details.

Logs can help responders review:

- Event processing.
- Resource scope checks.
- Remediation results.
- Errors and exceptions.
- Lambda execution activity.

SNS provides the notification mechanism for subscribed responders. Email subscriptions require confirmation.

## 7. Operational Dependencies and Limitations

- CloudTrail must be configured separately; this template does not create or enable a CloudTrail trail.
- The CloudFormation template requires a VPC ID parameter.
- EventBridge detection depends on the configured event patterns and available CloudTrail events.
- Local unit tests use mocked AWS clients and do not verify actual AWS service behaviour.
- Automated remediation may disrupt legitimate access and requires additional safeguards before production use.
- Human approval, recovery procedures, monitoring, and security review are recommended for production environments.

## 8. Design Summary

The architecture demonstrates a basic cloud security incident-response workflow:

1. Detect selected AWS API activity.
2. Match events using EventBridge.
3. Generate notifications through SNS.
4. Apply restricted remediation logic through Lambda.
5. Record execution activity in CloudWatch.
6. Support manual investigation and recovery through documented runbooks.
