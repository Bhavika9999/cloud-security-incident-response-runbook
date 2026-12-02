
import os
import json
import importlib.util
from unittest.mock import patch

from flask import Flask, render_template_string

# Dummy credentials: local mock testing only
os.environ["SNS_TOPIC_ARN"] = (
    "arn:aws:sns:us-east-1:123456789012:demo-topic"
)
os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
os.environ["AWS_EC2_METADATA_DISABLED"] = "true"

app = Flask(__name__)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Cloud Security Incident Response</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #eef2f7;
            margin: 0;
            padding: 30px;
            color: #172033;
        }
        .container {
            max-width: 950px;
            margin: auto;
        }
        header {
            background: #172b4d;
            color: white;
            padding: 28px;
            border-radius: 12px;
            text-align: center;
        }
        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
            gap: 18px;
            margin-top: 25px;
        }
        .card {
            background: white;
            padding: 22px;
            border-radius: 12px;
            box-shadow: 0 3px 12px #00000012;
        }
        button {
            background: #1769aa;
            color: white;
            border: none;
            padding: 12px 18px;
            border-radius: 7px;
            cursor: pointer;
            width: 100%;
            font-size: 15px;
        }
        button:hover {
            background: #104d80;
        }
        .result {
            background: white;
            margin-top: 25px;
            padding: 22px;
            border-radius: 12px;
        }
        pre {
            white-space: pre-wrap;
            overflow-wrap: anywhere;
            background: #f1f4f8;
            padding: 15px;
            border-radius: 8px;
        }
        .note {
            margin-top: 22px;
            color: #765500;
            background: #fff3cd;
            padding: 15px;
            border-radius: 8px;
        }
    </style>
</head>
<body>
<div class="container">

<header>
    <h1>Cloud Security Incident Response</h1>
    <p>AWS Security Monitoring & Automated Response Dashboard</p>
</header>

<div class="cards">

    <div class="card">
        <h2>Alert Handler</h2>
        <p>Detect CloudTrail security events and generate alerts.</p>
        <form method="POST" action="/run/alert">
            <button type="submit">Run Alert Demo</button>
        </form>
    </div>

    <div class="card">
        <h2>S3 Remediation</h2>
        <p>Simulate containment of public S3 bucket access.</p>
        <form method="POST" action="/run/s3">
            <button type="submit">Run S3 Demo</button>
        </form>
    </div>

    <div class="card">
        <h2>Security Group</h2>
        <p>Simulate removal of a public ingress rule.</p>
        <form method="POST" action="/run/sg">
            <button type="submit">Run Security Group Demo</button>
        </form>
    </div>

</div>

{% if result %}
<div class="result">
    <h2>Demo Execution Result</h2>
    <pre>{{ result }}</pre>
</div>
{% endif %}

<div class="note">
    <strong>Local Demo Mode:</strong>
    All AWS operations are mocked. No real AWS resources are modified
    and no real SNS messages are sent.
</div>

</div>
</body>
</html>
"""


@app.route("/")
def home():
    return render_template_string(HTML)


@app.route("/run/alert", methods=["POST"])
def run_alert():
    try:
        m = load_module(
            "alert_demo",
            "lambda/alert_handler/app.py"
        )

        event = {
            "id": "dashboard-event-001",
            "detail": {
                "eventName": "PutBucketPolicy",
                "requestParameters": {
                    "bucketName": "demo-bucket"
                }
            }
        }

        with patch.object(m.sns, "publish") as mock_sns:
            result = m.lambda_handler(event, None)

        output = {
            "demo": "Alert Handler",
            "result": result,
            "sns_mock_called": mock_sns.called,
            "sns_message": mock_sns.call_args.kwargs["Message"]
        }

        return render_template_string(
            HTML, result=json.dumps(output, indent=4)
        )

    except Exception as e:
        return render_template_string(
            HTML, result=f"Error: {e}"
        )


@app.route("/run/s3", methods=["POST"])
def run_s3():
    try:
        m = load_module(
            "s3_demo",
            "lambda/remediate_s3_public/app.py"
        )

        m.LAB_BUCKET_NAME = "approved-lab"

        event = {
            "detail": {
                "requestParameters": {
                    "bucketName": "approved-lab"
                }
            }
        }

        with patch.object(m.s3, "put_public_access_block") as block, \
             patch.object(m.s3, "delete_bucket_policy") as policy, \
             patch.object(m.s3, "put_bucket_acl") as acl:

            result = m.lambda_handler(event, None)

        output = {
            "demo": "S3 Remediation",
            "result": result,
            "public_access_block_called": block.called,
            "policy_delete_called": policy.called,
            "private_acl_called": acl.called
        }

        return render_template_string(
            HTML, result=json.dumps(output, indent=4)
        )

    except Exception as e:
        return render_template_string(
            HTML, result=f"Error: {e}"
        )


@app.route("/run/sg", methods=["POST"])
def run_sg():
    try:
        m = load_module(
            "sg_demo",
            "lambda/remediate_open_security_group/app.py"
        )

        m.LAB_SECURITY_GROUP_ID = "sg-lab123"

        event = {
            "detail": {
                "requestParameters": {
                    "groupId": "sg-lab123"
                }
            }
        }

        fake_group = {
            "SecurityGroups": [{
                "GroupId": "sg-lab123",
                "IpPermissions": [{
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
                }]
            }]
        }

        with patch.object(
            m.ec2,
            "describe_security_groups",
            return_value=fake_group
        ), patch.object(
            m.ec2,
            "revoke_security_group_ingress"
        ) as revoke:

            result = m.lambda_handler(event, None)

        output = {
            "demo": "Security Group Remediation",
            "result": result,
            "revoke_mock_called": revoke.called,
            "mock_request": str(revoke.call_args)
        }

        return render_template_string(
            HTML, result=json.dumps(output, indent=4)
        )

    except Exception as e:
        return render_template_string(
            HTML, result=f"Error: {e}"
        )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
