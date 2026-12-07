"""
CloudShield AWS collector (read-only).

Hardening (C-01, C-02):
  * Read-only by construction: every boto3 client made here carries a
    `before-parameter-build` hook that refuses any API operation whose name does not start
    with Describe/List/Get (plus a short allow-list). A write call raises
    ReadOnlyViolation before any request is signed or sent.
  * Short-lived credentials: when CLOUDSHIELD_AWS_ROLE_ARN is set the collector
    assumes that role through STS for 15 minutes (optionally with an external
    id). Attach the policy in docs/aws-readonly-policy.json to that role.
    Never use administrator keys for scanning.
  * Coverage is explicit: an AccessDenied or other API error is recorded in
    `coverage_gaps` and the affected attribute is set to None ("unknown"),
    never silently to a compliant value.
  * Pagination for IAM roles, attached policies and security groups, and
    configurable regions (CLOUDSHIELD_AWS_REGIONS, comma separated).
"""

import os
import logging
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError, BotoCoreError

logger = logging.getLogger("cloudshield.aws")

READ_ONLY_PREFIXES = ("Describe", "List", "Get", "Head")
READ_ONLY_EXTRA = {"GetCallerIdentity", "AssumeRole"}


class ReadOnlyViolation(RuntimeError):
    """Raised when collector code attempts a mutating AWS API call."""


def _enforce_read_only(model, **kwargs):
    name = model.name
    if name in READ_ONLY_EXTRA or name.startswith(READ_ONLY_PREFIXES):
        return
    raise ReadOnlyViolation(f"Blocked non read-only AWS call: {name}")


def read_only_client(session, service, **kwargs):
    """Create a boto3 client that cannot perform write operations."""
    client = session.client(service, **kwargs)
    client.meta.events.register("before-parameter-build.*.*", _enforce_read_only)
    return client


def get_boto_session():
    """
    Return a boto3 session for scanning, or None if no credentials exist.
    Prefers short-lived assumed-role credentials when a role ARN is set.
    """
    base = boto3.Session()
    if not base.get_credentials():
        return None

    role_arn = os.environ.get("CLOUDSHIELD_AWS_ROLE_ARN", "").strip()
    if not role_arn:
        logger.warning("Scanning with ambient AWS credentials. Set CLOUDSHIELD_AWS_ROLE_ARN "
                       "to a read-only role for least privilege.")
        return base

    params = {"RoleArn": role_arn, "RoleSessionName": "cloudshield-readonly-scan",
              "DurationSeconds": 900}
    ext_id = os.environ.get("CLOUDSHIELD_AWS_EXTERNAL_ID", "").strip()
    if ext_id:
        params["ExternalId"] = ext_id
    sts = read_only_client(base, "sts")
    creds = sts.assume_role(**params)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def _scan_regions(session):
    env = os.environ.get("CLOUDSHIELD_AWS_REGIONS", "").strip()
    if env:
        return [r.strip() for r in env.split(",") if r.strip()]
    return [session.region_name or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"]


def _gap(gaps, service, resource, error):
    code = error.response.get("Error", {}).get("Code", "Error") if isinstance(error, ClientError) else type(error).__name__
    gaps.append({"service": service, "resource": resource, "error": code})
    logger.info("[AWS] coverage gap %s %s: %s", service, resource, code)


def fetch_s3_data(session, gaps=None):
    """Fetch S3 buckets. Unknown attributes are None, never a guessed value."""
    gaps = gaps if gaps is not None else []
    s3 = read_only_client(session, "s3")
    result = []
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except (ClientError, BotoCoreError) as e:
        _gap(gaps, "s3", "*", e)
        return result

    for bucket in buckets:
        name = bucket["Name"]
        entry = {"name": name, "public": None, "acl": None,
                 "encryption": {"enabled": None}, "logging": {"enabled": None}}

        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            entry["public"] = not (cfg.get("IgnorePublicAcls") and cfg.get("RestrictPublicBuckets"))
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") == "NoSuchPublicAccessBlockConfiguration":
                entry["public"] = True
            else:
                _gap(gaps, "s3", name + ":public_access_block", e)

        try:
            acl = s3.get_bucket_acl(Bucket=name)
            entry["acl"] = "private"
            for grant in acl.get("Grants", []):
                if grant.get("Grantee", {}).get("URI") in (
                        "http://acs.amazonaws.com/groups/global/AllUsers",
                        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"):
                    entry["acl"] = "public-read"
                    entry["public"] = True
                    break
        except ClientError as e:
            _gap(gaps, "s3", name + ":acl", e)

        try:
            s3.get_bucket_encryption(Bucket=name)
            entry["encryption"]["enabled"] = True
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") == "ServerSideEncryptionConfigurationNotFoundError":
                entry["encryption"]["enabled"] = False
            else:
                _gap(gaps, "s3", name + ":encryption", e)

        try:
            entry["logging"]["enabled"] = "LoggingEnabled" in s3.get_bucket_logging(Bucket=name)
        except ClientError as e:
            _gap(gaps, "s3", name + ":logging", e)

        result.append(entry)
    return result


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def fetch_iam_data(session, gaps=None):
    """Fetch every IAM role (paginated) with all Allow statements of its policies."""
    gaps = gaps if gaps is not None else []
    iam = read_only_client(session, "iam")
    result = []
    try:
        roles = [r for page in iam.get_paginator("list_roles").paginate() for r in page.get("Roles", [])]
    except (ClientError, BotoCoreError) as e:
        _gap(gaps, "iam", "roles", e)
        return result

    for role in roles:
        name = role["RoleName"]
        policies = []
        try:
            attached = [p for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=name)
                        for p in page.get("AttachedPolicies", [])]
            for ap in attached:
                meta = iam.get_policy(PolicyArn=ap["PolicyArn"])
                doc = iam.get_policy_version(PolicyArn=ap["PolicyArn"],
                                             VersionId=meta["Policy"]["DefaultVersionId"])
                for stmt in _as_list(doc["PolicyVersion"]["Document"].get("Statement")):
                    if stmt.get("Effect") != "Allow":
                        continue
                    for action in _as_list(stmt.get("Action")):
                        for resource in _as_list(stmt.get("Resource")):
                            policies.append({"name": ap["PolicyName"], "action": action, "resource": resource})
        except (ClientError, BotoCoreError) as e:
            _gap(gaps, "iam", name + ":policies", e)
            policies = None

        mfa_req = False
        for stmt in _as_list(role.get("AssumeRolePolicyDocument", {}).get("Statement")):
            cond = stmt.get("Condition", {})
            for op in ("Bool", "BoolIfExists"):
                if str(cond.get(op, {}).get("aws:MultiFactorAuthPresent", "")).lower() == "true":
                    mfa_req = True

        result.append({"name": name, "mfa_required": mfa_req, "policies": policies})
    return result


def fetch_ec2_security_groups(session, gaps=None, regions=None):
    """Fetch security groups across the configured regions (paginated)."""
    gaps = gaps if gaps is not None else []
    result = []
    for region in regions or _scan_regions(session):
        ec2 = read_only_client(session, "ec2", region_name=region)
        try:
            pages = ec2.get_paginator("describe_security_groups").paginate()
            for page in pages:
                for sg in page.get("SecurityGroups", []):
                    rules = []
                    for perm in sg.get("IpPermissions", []):
                        port = perm.get("FromPort", "any")
                        for r in perm.get("IpRanges", []):
                            rules.append({"protocol": perm.get("IpProtocol", "tcp"), "port": port,
                                          "cidr": r.get("CidrIp")})
                        for r in perm.get("Ipv6Ranges", []):
                            rules.append({"protocol": perm.get("IpProtocol", "tcp"), "port": port,
                                          "cidr": r.get("CidrIpv6")})
                    result.append({"name": sg.get("GroupName", "unknown"), "id": sg.get("GroupId"),
                                   "region": region, "ingress_rules": rules})
        except (ClientError, BotoCoreError) as e:
            _gap(gaps, "ec2", region + ":security_groups", e)
    return result


def generate_live_cloud_config(session=None) -> dict:
    """
    Fetch live AWS state with a read-only collector. Returns None when no
    credentials exist. `coverage_gaps` lists everything that could not be read.
    """
    session = session or get_boto_session()
    if not session:
        return None

    gaps = []
    regions = _scan_regions(session)
    config = {
        "resource_type": "aws_environment",
        "collector": {"mode": "read_only", "regions": regions,
                      "collected_at": datetime.now(timezone.utc).isoformat()},
        "s3_buckets": fetch_s3_data(session, gaps),
        "iam_roles": fetch_iam_data(session, gaps),
        "security_groups": fetch_ec2_security_groups(session, gaps, regions),
        "containers": [],
        "rds_instances": [],
        "vpcs": [],
    }
    config["coverage_gaps"] = gaps
    return config
