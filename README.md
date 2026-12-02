# AWS Cloud Security Incident Response Runbook & Automation

**Project Type:** Educational AWS Security Engineering Lab  
**Scenario:** Suspicious S3 bucket configuration and overly permissive security-group ingress  
**Framework:** NIST SP 800-61 Incident Response Lifecycle

## 1. Project Overview

This project demonstrates how cloud security incidents can be detected, analyzed, and contained using AWS services and automated response playbooks.

It focuses on two security scenarios:

- S3 bucket public-access misconfiguration.
- Security groups containing internet-wide inbound access rules.

The project includes an AWS CloudFormation template, Python-based AWS Lambda functions, incident response documentation, and automated unit tests using mocks.

**Important:** This project is designed for educational and local testing purposes. No live AWS deployment or real-world incident remediation has been performed as part of the verified tests.

## 2. Project Objectives

- Understand common AWS cloud security risks.
- Demonstrate event-based security alerting.
- Implement scoped automated remediation logic.
- Follow an incident response lifecycle.
- Document manual intervention and recovery procedures.
- Validate remediation logic through automated unit tests.

## 3. Architecture Overview

The proposed architecture uses the following AWS services:

1. **AWS CloudTrail:** Records relevant AWS API activity. CloudTrail must be enabled separately.
2. **Amazon EventBridge:** Matches configured security-related API events.
3. **AWS Lambda:** Processes alerts and executes remediation playbooks.
4. **Amazon SNS:** Sends security notifications.
5. **Amazon CloudWatch Logs:** Stores Lambda execution logs.
6. **AWS CloudFormation:** Defines the infrastructure as code.

### Automated Response Playbooks

**S3 Public-Access Remediation**
- Enables all four S3 Block Public Access settings.
- Removes the bucket policy from the approved lab bucket.
- Attempts to reset the bucket ACL to private where supported.
- Skips buckets outside the configured lab scope.

**Security-Group Remediation**
- Identifies internet-wide IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) ingress CIDRs.
- Targets only the configured lab security group.
- Preserves narrower CIDR entries.
- Skips security groups outside the approved lab scope.

## 4. Security Design

The CloudFormation template follows secure-by-default principles:

- All four S3 Block Public Access settings are enabled.
- S3 Object Ownership is configured as BucketOwnerEnforced.
- The lab security group starts without ingress rules.
- Remediation Lambda functions check the configured lab resource IDs before making changes.
- IAM permissions are scoped to the designated lab resources where supported.

Automated remediation can affect legitimate access. Production systems should use human approval, change management, monitoring, and resource-specific testing before enabling automated actions.

## 5. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Lambda functions and unit tests |
| AWS CloudFormation | Infrastructure definition |
| AWS Lambda | Alert handling and remediation |
| Amazon EventBridge | Event-based detection |
| Amazon SNS | Notifications |
| Amazon S3 | Lab storage resource |
| Amazon EC2 | Security-group resource |
| CloudTrail | API event source |
| CloudWatch Logs | Execution logging |
| boto3 | AWS SDK for Python |
| unittest | Automated testing |
| cfn-lint | CloudFormation template validation |

## 6. Project Structure

```text
cloud_security_incident_response_runbook/
├── README.md
├── requirements.txt
├── cloudformation/
│   └── security-monitoring-stack.yaml
├── docs/
│   ├── incident_response_runbook.md
│   ├── manual_intervention.md
│   ├── architecture.md
│   └── testing_and_demo.md
├── lambda/
│   ├── alert_handler/
│   │   └── app.py
│   ├── remediate_s3_public/
│   │   └── app.py
│   └── remediate_open_security_group/
│       └── app.py
└── tests/
    └── test_playbooks.py
```

## 7. Prerequisites

For local project validation:

- Python 3.12 or a compatible newer Python version.
- pip.
- boto3.
- cfn-lint.

The Lambda runtime specified in the CloudFormation template is Python 3.12.

## 8. Local Setup

Open the project directory in VS Code or a terminal.

Install the dependencies:

```bash
python -m pip install -r requirements.txt
```

## 9. Testing and Validation

Run the following commands from the project root directory.

**Run unit tests:**

```bash
python -m unittest discover -s tests -v
```

**Compile Python files:**

```bash
python -m compileall lambda tests
```

**Validate the CloudFormation template:**

```bash
cfn-lint cloudformation/security-monitoring-stack.yaml
```

### Test Results

The project currently contains 11 automated unit tests.

All 11 tests passed during local validation.

The tests cover:

- S3 event parsing.
- Missing S3 bucket information.
- Skipping buckets outside the approved lab scope.
- IPv4 and IPv6 internet-wide CIDR detection.
- Preserving narrower CIDR entries.
- Security-group ID extraction.
- Missing security-group information.
- Skipping security groups outside the approved lab scope.
- Verifying that only internet-wide CIDRs are selected for revocation.

CloudFormation linting and Python compilation also completed without reported errors.

**Note:** These results demonstrate local code and template validation. They do not establish that the infrastructure has been deployed or tested in a live AWS account.

## 10. Incident Response Lifecycle

The documentation follows the major phases of the NIST incident response lifecycle:

1. **Preparation:** Define responsibilities, resources, and response procedures.
2. **Detection and Analysis:** Review alerts and investigate suspicious API activity.
3. **Containment:** Restrict the affected lab resource through approved response procedures.
4. **Eradication:** Address the underlying configuration issue.
5. **Recovery:** Restore verified and authorized services.
6. **Post-Incident Activity:** Record findings and improve security controls.

Refer to `docs/incident_response_runbook.md` for the detailed procedure.

## 11. Important Security Notes

- CloudTrail must be enabled separately; the template does not create or configure a CloudTrail trail.
- EventBridge monitors only the API event names configured in the template. It does not detect every possible security incident.
- SNS email subscriptions require confirmation before email notifications can be received.
- The CloudFormation template requires an existing VPC ID as a parameter.
- S3 remediation can remove legitimate bucket-policy access and should be reviewed before production use.
- Security-group remediation is restricted to the configured lab security group.
- Do not upload real or sensitive information to lab resources.
- Do not use production resources for testing.

## 12. Documentation

Additional project documentation is available in the `docs/` directory:

- `architecture.md` – Architecture and AWS component details.
- `incident_response_runbook.md` – Incident response procedures.
- `manual_intervention.md` – Manual investigation and response guidance.
- `testing_and_demo.md` – Local testing and validation details.

## 13. Future Enhancements

Possible future improvements include:

- Human approval before automated remediation.
- Additional CloudWatch alarms and monitoring.
- Dead-letter queues for failed event processing.
- Improved audit logging and evidence retention.
- Centralized security monitoring.
- Additional automated security tests.

## 14. Conclusion

This project demonstrates an educational approach to AWS cloud security incident response through event-driven alerting, scoped remediation logic, infrastructure-as-code design, and documented response procedures.

It provides a foundation for understanding cloud security monitoring and incident response automation while emphasizing safe testing and controlled remediation.

---

**Project:** AWS Cloud Security Incident Response Runbook & Automation  
**Category:** Cloud Security / AWS / Python Automation