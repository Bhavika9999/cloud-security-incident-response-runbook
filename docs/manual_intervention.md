
# Manual Intervention Guide

This guide describes the manual response process when an automated incident-response playbook fails, times out, lacks permissions, or requires human approval.

## 1. First Response to an Alert

When an incident alert is received:

1. Acknowledge the SNS notification.
2. Create an incident ticket.
3. Record the alert timestamp, AWS account, region, event ID, actor, source IP, user agent, resource name or ID, and Lambda request ID.
4. Review the relevant EventBridge rule metrics.
5. Examine the Lambda execution logs in CloudWatch.
6. Verify the actual resource configuration before classifying the incident.
7. Preserve relevant evidence before making changes.

Do not assume that an alert automatically confirms public exposure or a successful attack.

## 2. S3 Bucket Public-Access Incident

### Investigation

Review the following configuration details:

- S3 Block Public Access settings.
- Bucket policy and policy status.
- Bucket ACL configuration.
- Object Ownership settings.
- Recent CloudTrail management events.

### Evidence Preservation

Before making changes:

1. Record the bucket name and AWS region.
2. Capture the current bucket configuration.
3. Preserve relevant CloudTrail event records.
4. Record the incident timestamp and affected resource.
5. Store evidence in an approved secure location.

If a bucket policy does not exist, document that observation.

### Containment

After verification and authorization:

1. Enable all four S3 Block Public Access controls.
2. Review the bucket policy for unauthorized public permissions.
3. Remove unauthorized policy configurations only after approval.
4. Review ACL permissions and restore private access where appropriate.
5. Confirm that Object Ownership settings are appropriate.

### Recovery and Verification

- Verify all four Block Public Access settings.
- Review the effective bucket policy status.
- Verify the bucket ACL and ownership configuration.
- Ask the authorized application owner to validate legitimate access.
- Document any service interruption and recovery action.

Do not restore a suspicious policy simply to restore application access.

## 3. Security Group Open-Ingress Incident

### Investigation

Review the affected Security Group and record:

- Security Group ID.
- VPC ID.
- Affected AWS region.
- Ingress protocol.
- Port range.
- IPv4 and IPv6 CIDR ranges.
- Associated workload or application.

Identify internet-wide rules, including:

- IPv4: `0.0.0.0/0`
- IPv6: `::/0`

Determine whether the rule is authorized and required.

### Evidence Preservation

Before remediation:

1. Capture the existing Security Group configuration.
2. Preserve the relevant CloudTrail event.
3. Record the exact rule details.
4. Identify the workload owner.
5. Obtain approval for changes that may affect service availability.

### Containment

After approval:

1. Review the identified public ingress permissions.
2. Revoke only confirmed unauthorized permissions.
3. Preserve legitimate and narrower trusted CIDR entries.
4. Avoid modifying unrelated Security Group rules.
5. Coordinate with the workload owner before introducing replacement access rules.

### Recovery and Verification

- Review the updated Security Group configuration.
- Confirm that unauthorized public ingress permissions are no longer present.
- Verify that approved application connectivity still works.
- Record the remediation result and any service impact.

## 4. Automation Failure Troubleshooting

| Symptom | Investigation / Action |
|---|---|
| SNS email not received | Check subscription confirmation, topic configuration, and spam folder |
| EventBridge rule not triggered | Review CloudTrail event availability, event pattern, region, and rule state |
| Lambda AccessDenied | Review execution-role permissions and resource scope |
| Lambda timeout | Examine CloudWatch logs and identify the operation causing delay |
| S3 remediation causes access issues | Escalate to the bucket owner and review approved access configuration |
| Security Group change interrupts service | Coordinate with the workload owner and review approved network requirements |
| Event payload has no resource ID | Review the original CloudTrail event and incident evidence |

## 5. Escalation Procedure

Stop automated remediation and escalate to the Incident Commander, cloud platform owner, and data owner when:

- The affected resource is production or business-critical.
- Resource ownership is unclear.
- A change may interrupt customer traffic.
- Evidence suggests credential compromise or data exfiltration.
- The target resource cannot be confidently identified.
- The remediation function behaves unexpectedly.

Human approval is required before potentially disruptive manual changes.

## 6. Documentation and Closure

Before closing an incident, record:

- Incident summary.
- Detection source and timestamp.
- Affected resources.
- Evidence collected.
- Investigation findings.
- Containment and recovery actions.
- Approval details.
- Service impact.
- Lessons learned and preventive recommendations.

## 7. Important Safety and Operational Notes

- Do not experiment with public access settings on real resources.
- Do not modify production resources during project demonstrations.
- Use local mocked tests for the project demonstration.
- Restrict remediation permissions to approved lab resources.
- Require human approval for potentially disruptive production remediation.
- Maintain backups and recovery procedures.
