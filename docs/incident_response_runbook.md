
# Incident Response Runbook: Suspected S3 Data Exposure

**Runbook ID:** AWS-IR-001  
**Severity:** SEV-2 by default; raise to SEV-1 if sensitive data exposure or ongoing exfiltration is confirmed.  
**Incident Owner:** Cloud Security Incident Commander  
**Scope:** AWS S3 exposure and companion Security Group ingress monitoring.

## 1. Purpose and Activation Criteria

Use this runbook when monitoring detects:

- S3 bucket policy, ACL, or Public Access Block configuration changes.
- A bucket configuration that may permit public access.
- Unexpected anonymous or public object access.
- Unusual object access activity or suspicious data transfers.
- A Security Group ingress configuration containing `0.0.0.0/0` or `::/0`.

An API event is a detection signal, not proof of exposure. Always verify the resulting resource configuration and assess data sensitivity.

## 2. Roles and Communications

| Role | Responsibility |
|---|---|
| Incident Commander | Declares severity, assigns tasks, and approves disruptive containment |
| Cloud Security | Validates findings and coordinates containment and evidence preservation |
| Cloud Platform / SRE | Assesses application impact and restores approved configurations |
| Data Owner / Privacy | Identifies affected data and evaluates notification obligations |
| Scribe | Maintains the incident timeline, decisions, and evidence references |

Use the organization's approved incident communication channel.

Never include credentials, secrets, or sensitive object contents in incident tickets or chat messages.

## 3. NIST-Aligned Incident Response Lifecycle

### A. Preparation

1. Maintain an inventory of buckets, owners, data classifications, and approved access patterns.
2. Configure CloudTrail management events and appropriate S3 data events for sensitive resources.
3. Enable S3 Block Public Access at account or organization level where appropriate.
4. Maintain tested backups and versioning for critical data.
5. Review SNS subscriptions, EventBridge rules, Lambda permissions, and CloudWatch logging.
6. Maintain approved baseline bucket policies and Security Group configurations.
7. Define incident contacts and privacy/legal escalation procedures.

### B. Detection and Analysis

1. CloudTrail records supported API activity.
2. EventBridge evaluates configured event patterns.
3. The alert Lambda processes matching events and publishes notifications through SNS.
4. The responder acknowledges the alert and records the incident start time.
5. Review the original CloudTrail event and relevant CloudWatch logs.
6. Validate the actual resource configuration through an authorized, approved investigation process.

Establish:

- Who performed the change.
- Whether the activity was authorized.
- Whether public access was actually possible.
- Whether account, bucket, access-point, policy, ACL, and Object Ownership settings affect access.
- What data was present and its classification.
- Whether available logs indicate unusual or unauthorized access.

Assign severity according to the organization's impact matrix.

Escalate immediately when regulated, confidential, or customer data may be affected.

### C. Containment

**Automated response**

The project contains two remediation playbooks:

1. S3 remediation: enables all four bucket-level Block Public Access controls, attempts to remove the bucket policy, and attempts to reset ACL permissions to private.
2. Security Group remediation: identifies internet-wide IPv4 and IPv6 ingress CIDR entries and prepares revocation requests for those entries.

Both playbooks are restricted to their configured lab resources.

Review the alert, Lambda execution result, and CloudWatch logs before determining whether containment succeeded.

**Manual response**

If automation fails or human approval is required:

1. Notify the Incident Commander and relevant resource owner.
2. Preserve relevant evidence.
3. Verify the affected resource and its current configuration.
4. Obtain authorization before potentially disruptive changes.
5. Follow the procedures in `manual_intervention.md`.
6. Verify containment and document the result.

Automated removal of a bucket policy or ACL changes can disrupt legitimate application access. Production use therefore requires appropriate approval and recovery procedures.

### D. Eradication

After containment:

1. Identify the initial access path, such as compromised credentials, excessive IAM permissions, or unauthorized API activity.
2. Escalate suspected credential compromise through the organization's identity-response process.
3. Review unauthorized IAM policies, trust relationships, and access activity.
4. Review relevant CloudTrail activity across IAM, S3, EC2, KMS, and STS.
5. Remove unauthorized configurations only after evidence preservation and approval.
6. Correct infrastructure-as-code configurations to prevent recurrence.
7. Review other resources for similar misconfigurations.

### E. Recovery

1. Obtain approval from the data owner and platform team for the intended access model.
2. Restore an approved least-privilege bucket policy where required.
3. Verify account, bucket, and access-point protection settings.
4. Test legitimate application access using approved IAM roles.
5. Validate Security Group ingress against approved source CIDRs and required ports.
6. Confirm backup availability and investigate potential data integrity issues.
7. Restore services gradually and monitor application behaviour.
8. Maintain heightened monitoring during the organization's defined post-incident period.

### F. Post-Incident Activity

1. Complete the incident timeline.
2. Record affected resources and data classifications.
3. Document the estimated exposure window and evidence locations.
4. Conduct a blameless incident review.
5. Identify control gaps and assign corrective actions.
6. Update detections, runbooks, tests, IAM boundaries, and infrastructure templates.
7. Consult privacy and legal teams regarding notification obligations.

## 4. Evidence Checklist

- CloudTrail event records and event IDs.
- EventBridge event payloads and rule names.
- Lambda CloudWatch log streams and request IDs.
- Before-and-after S3 configuration snapshots.
- Security Group configuration snapshots.
- IAM principal, session, and source IP details.
- Relevant S3 access logs and CloudTrail data events.
- Incident timeline, approvals, and recovery validation records.

Store evidence in an approved secure location with appropriate access controls.

## 5. Exit Criteria

Close the incident only when:

- The unauthorized exposure path has been addressed.
- Approved application access has been restored and tested.
- Credential and persistence concerns have been investigated.
- Monitoring is active.
- Data-owner and privacy reviews are complete.
- Follow-up actions have assigned owners.

## 6. Project Implementation Notes

- CloudTrail must be configured separately; the CloudFormation template does not create or enable a CloudTrail trail.
- SNS email subscriptions require confirmation.
- The CloudFormation template requires a VPC ID parameter.
- Local unit tests use mocked AWS clients and do not verify live AWS behaviour.
- Production deployment requires additional review of IAM permissions, approval workflows, monitoring, and recovery procedures.
