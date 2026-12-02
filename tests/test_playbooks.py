
import importlib.util
import os
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(__file__))


def load_module(module_name, relative_path):
    path = os.path.join(ROOT, relative_path)
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sg_app = load_module(
    "sg_playbook",
    os.path.join("lambda", "remediate_open_security_group", "app.py"),
)

s3_app = load_module(
    "s3_playbook",
    os.path.join("lambda", "remediate_s3_public", "app.py"),
)


class TestSecurityGroupHelpers(unittest.TestCase):

    def test_detects_ipv4_world_open(self):
        ipv4, ipv6 = sg_app._public_ingress_ranges({
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
        })
        self.assertEqual(len(ipv4), 1)
        self.assertEqual(ipv6, [])

    def test_detects_ipv6_world_open(self):
        ipv4, ipv6 = sg_app._public_ingress_ranges({
            "Ipv6Ranges": [{"CidrIpv6": "::/0"}]
        })
        self.assertEqual(ipv4, [])
        self.assertEqual(len(ipv6), 1)

    def test_preserves_narrow_cidr(self):
        ipv4, ipv6 = sg_app._public_ingress_ranges({
            "IpRanges": [{"CidrIp": "203.0.113.0/24"}]
        })
        self.assertEqual(ipv4, [])
        self.assertEqual(ipv6, [])

    def test_preserves_trusted_range(self):
        permission = {
            "IpRanges": [
                {"CidrIp": "0.0.0.0/0"},
                {"CidrIp": "203.0.113.0/24"}
            ]
        }
        ipv4, ipv6 = sg_app._public_ingress_ranges(permission)
        self.assertEqual(ipv4, [{"CidrIp": "0.0.0.0/0"}])
        self.assertEqual(ipv6, [])

    def test_extracts_security_group_id(self):
        event = {
            "detail": {
                "requestParameters": {"groupId": "sg-12345"}
            }
        }
        self.assertEqual(sg_app._group_id(event), "sg-12345")

    def test_missing_security_group_fails(self):
        with self.assertRaises(ValueError):
            sg_app._group_id({"detail": {"requestParameters": {}}})


class TestS3EventParsing(unittest.TestCase):

    def test_extracts_bucket(self):
        event = {
            "detail": {
                "requestParameters": {"bucketName": "lab-example"}
            }
        }
        self.assertEqual(s3_app._bucket_name(event), "lab-example")

    def test_missing_bucket_fails_closed(self):
        with self.assertRaises(ValueError):
            s3_app._bucket_name({
                "detail": {"requestParameters": {}}
            })


class TestS3Remediation(unittest.TestCase):

    def test_skips_bucket_outside_lab_scope(self):
        s3_app.LAB_BUCKET_NAME = "approved-lab"

        event = {
            "detail": {
                "requestParameters": {
                    "bucketName": "other-bucket"
                }
            }
        }

        with patch.object(s3_app.s3, "put_public_access_block") as block, \
             patch.object(s3_app.s3, "delete_bucket_policy") as policy, \
             patch.object(s3_app.s3, "put_bucket_acl") as acl:

            result = s3_app.lambda_handler(event, None)

            self.assertEqual(result["status"], "skipped")
            block.assert_not_called()
            policy.assert_not_called()
            acl.assert_not_called()

    def test_successful_s3_remediation_with_mocks(self):
        s3_app.LAB_BUCKET_NAME = "approved-lab"

        event = {
            "detail": {
                "requestParameters": {
                    "bucketName": "approved-lab"
                }
            }
        }

        with patch.object(
            s3_app.s3, "put_public_access_block"
        ) as block, patch.object(
            s3_app.s3, "delete_bucket_policy"
        ) as policy, patch.object(
            s3_app.s3, "put_bucket_acl"
        ) as acl:

            result = s3_app.lambda_handler(event, None)

            self.assertEqual(result["status"], "contained")
            self.assertTrue(result["public_access_block_enabled"])
            self.assertTrue(result["bucket_policy_delete_requested"])
            self.assertTrue(result["bucket_acl_reset"])

            block.assert_called_once()
            policy.assert_called_once_with(Bucket="approved-lab")
            acl.assert_called_once_with(
                Bucket="approved-lab",
                ACL="private"
            )

            print("\nS3 MOCK DEMO RESULT:")
            print(result)


class TestSecurityGroupRemediation(unittest.TestCase):

    def test_skips_group_outside_lab_scope(self):
        sg_app.LAB_SECURITY_GROUP_ID = "sg-lab123"

        event = {
            "detail": {
                "requestParameters": {
                    "groupId": "sg-other123"
                }
            }
        }

        with patch.object(sg_app.ec2, "describe_security_groups") as describe, \
             patch.object(sg_app.ec2, "revoke_security_group_ingress") as revoke:

            result = sg_app.lambda_handler(event, None)

            self.assertEqual(result["status"], "skipped")
            describe.assert_not_called()
            revoke.assert_not_called()

    def test_revoke_request_contains_only_public_cidr(self):
        sg_app.LAB_SECURITY_GROUP_ID = "sg-lab123"

        event = {
            "detail": {
                "requestParameters": {
                    "groupId": "sg-lab123"
                }
            }
        }

        mock_response = {
            "SecurityGroups": [{
                "IpPermissions": [{
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [
                        {"CidrIp": "0.0.0.0/0"},
                        {"CidrIp": "203.0.113.0/24"}
                    ]
                }]
            }]
        }

        with patch.object(
            sg_app.ec2,
            "describe_security_groups",
            return_value=mock_response
        ) as describe, patch.object(
            sg_app.ec2,
            "revoke_security_group_ingress"
        ) as revoke:

            result = sg_app.lambda_handler(event, None)

            describe.assert_called_once_with(GroupIds=["sg-lab123"])

            self.assertEqual(result["status"], "remediated")
            self.assertEqual(result["revoked_permission_count"], 1)

            call_args = revoke.call_args.kwargs
            revoked_ranges = call_args["IpPermissions"][0]["IpRanges"]

            self.assertEqual(
                revoked_ranges,
                [{"CidrIp": "0.0.0.0/0"}]
            )


if __name__ == "__main__":
    unittest.main()
