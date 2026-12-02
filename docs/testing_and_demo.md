
# Testing and Demonstration

## 1. Validation

Validate the CloudFormation template locally using cfn-lint:

```bash
cfn-lint cloudformation/security-monitoring-stack.yaml
```

No output indicates that cfn-lint reported no findings.

Compile Python files:

```bash
python -m compileall lambda tests
```

## 2. Local Unit Testing

Install project dependencies:

```bash
python -m pip install -r requirements.txt
```

Run the unit tests:

```bash
python -m unittest discover -s tests -v
```

The tests use mocked AWS clients. They do not connect to AWS or modify real cloud resources.

### Test coverage

- S3 CloudTrail event parsing.
- Missing S3 bucket information handling.
- Security Group event parsing.
- Missing Security Group ID handling.
- IPv4 and IPv6 public CIDR detection.
- Preservation of narrower CIDR entries.
- Skipping resources outside the approved lab scope.
- Verification that only public CIDR entries are included in mocked remediation requests.

## 3. Expected Test Results

A successful test run should display:

```text
Ran 11 tests

OK
```

The exact execution time may vary.

## 4. Security Validation

The project uses secure-by-default configurations:

- S3 Block Public Access controls are enabled.
- S3 bucket ownership controls use BucketOwnerEnforced.
- The lab Security Group starts without ingress rules.
- S3 remediation is restricted to the configured lab bucket.
- Security Group remediation is restricted to the configured lab Security Group.
- Only internet-wide IPv4 and IPv6 CIDR entries are selected for remediation.
- Other CIDR entries are preserved.

## 5. Architecture Demonstration

During the project demonstration, explain:

1. CloudTrail records supported API activity.
2. EventBridge evaluates matching event patterns.
3. Alert Lambda prepares incident notifications.
4. SNS provides the notification mechanism.
5. Remediation Lambda functions contain supported misconfigurations within the approved lab scope.
6. CloudWatch logs provide execution and troubleshooting information.

Note: CloudTrail must be configured separately. The CloudFormation template does not create or enable a CloudTrail trail.

## 6. Demonstration Checklist

- Explain the incident response problem.
- Explain the NIST incident response lifecycle.
- Show the CloudFormation template.
- Explain EventBridge event patterns.
- Show the alert handler and remediation Lambda code.
- Run the local unit tests.
- Show the successful test output.
- Explain the manual intervention procedure.
- Discuss limitations and production hardening requirements.

## 7. Important Safety Notes

- Do not test by exposing real S3 buckets or Security Groups.
- Do not use production AWS resources for demonstrations.
- Local unit tests use mocks and do not verify live AWS behaviour.
- Automatic remediation can affect legitimate access and should require human approval in production.
- Review IAM permissions, logging, monitoring, and recovery procedures before any supervised deployment.
