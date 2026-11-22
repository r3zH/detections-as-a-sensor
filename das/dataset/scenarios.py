"""Building blocks for the synthetic CloudTrail corpus.

Everything here is original, anonymized test data: account IDs are test-only,
all IP addresses come from the RFC 5737 documentation ranges, and no real
organization or vendor is referenced. The attack chain models the
"Opportunistic Credential Harvester" narrative from the talk:

    leaked key -> validate -> enumerate -> storage recon -> exfil
                -> resource abuse (cryptomining) -> persistence -> cover tracks
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

# Anonymized constants (documentation/test ranges only) ----------------------
REGIONS_NORMAL = ["eu-west-1", "us-east-1", "eu-central-1"]
REGIONS_UNUSUAL = ["ap-south-1", "sa-east-1", "me-south-1"]
BENIGN_IPS = [f"198.51.100.{n}" for n in range(10, 60)]       # "corporate"
AUTOMATION_IPS = [f"192.0.2.{n}" for n in range(10, 40)]      # "CI/CD, IaC"
ATTACKER_IPS = [f"203.0.113.{n}" for n in range(1, 254)]      # one per campaign

# Instance types a cryptomining actor reaches for vs. normal autoscaling.
GPU_INSTANCE_TYPES = ["p3.16xlarge", "p4d.24xlarge", "g5.48xlarge", "p5.48xlarge"]
NORMAL_INSTANCE_TYPES = ["t3.medium", "m5.large", "c5.xlarge", "t3.micro"]

UA_CLI = "aws-cli/2.15.0 Python/3.11 Linux/6.2 exec-env/CLI"
UA_SDK_BOTO = "Boto3/1.34 Python/3.11 Botocore/1.34"
UA_TERRAFORM = "APN/1.0 HashiCorp/1.0 Terraform/1.7"
UA_CONSOLE = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) console.aws.amazon.com"


def account_id(n: int) -> str:
    """Test-only 12-digit account id."""
    return f"{1000000000 + n:012d}"


def event_id(rng: random.Random) -> str:
    h = "%032x" % rng.getrandbits(128)
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_event(
    rng: random.Random,
    ts: datetime,
    acct: str,
    event_source: str,
    event_name: str,
    *,
    identity_type: str = "IAMUser",
    user_name: str = "svc-generic",
    access_key: str | None = None,
    source_ip: str,
    user_agent: str,
    region: str | None = None,
    read_only: bool = True,
    request_parameters: dict | None = None,
    additional_event_data: dict | None = None,
    error_code: str | None = None,
) -> dict:
    """Assemble one CloudTrail record. Field names are the native CloudTrail
    keys, which is exactly what Sigma CloudTrail rules match against."""
    region = region or rng.choice(REGIONS_NORMAL)
    access_key = access_key or (
        "SYNTHETICKEY" + ("%016X" % rng.getrandbits(64))[:16]
    )
    arn = f"arn:aws:iam::{acct}:user/{user_name}"
    identity = {
        "type": identity_type,
        "principalId": "AIDA" + ("%016X" % rng.getrandbits(64))[:16],
        "arn": arn,
        "accountId": acct,
        "accessKeyId": access_key,
        "userName": user_name,
    }
    if identity_type == "AssumedRole":
        identity["sessionContext"] = {
            "sessionIssuer": {"type": "Role", "userName": user_name, "accountId": acct},
            "attributes": {"mfaAuthenticated": "false"},
        }
    rec = {
        "eventVersion": "1.09",
        "eventID": event_id(rng),
        "eventTime": iso(ts),
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": region,
        "sourceIPAddress": source_ip,
        "userAgent": user_agent,
        "userIdentity": identity,
        "eventType": "AwsApiCall",
        "readOnly": read_only,
        "managementEvent": True,
        "recipientAccountId": acct,
        "requestParameters": request_parameters or None,
    }
    if additional_event_data is not None:
        rec["additionalEventData"] = additional_event_data
    if error_code is not None:
        rec["errorCode"] = error_code
    return rec


# --- the attack chain -------------------------------------------------------
def harvester_campaign(rng: random.Random, start: datetime, acct: str,
                       campaign_id: str, post_drift: bool) -> list[tuple[dict, dict]]:
    """One automated credential-harvester run. Returns (event, label) pairs.
    `post_drift` switches the resource-abuse step to an uncovered API, which
    makes the cryptomining rule quietly stop firing (rule decay)."""
    ip = rng.choice(ATTACKER_IPS)
    key = "SYNTHETICKEY" + ("%016X" % rng.getrandbits(64))[:16]
    user = f"leaked-dev-key-{rng.randint(1, 9)}"
    t = start
    out: list[tuple[dict, dict]] = []

    def add(src, name, **kw):
        nonlocal t
        t = t + timedelta(seconds=rng.randint(3, 40))
        ev = make_event(rng, t, acct, src, name, user_name=user,
                        access_key=key, source_ip=ip, user_agent=UA_SDK_BOTO, **kw)
        out.append((ev, {"event_id": ev["eventID"], "label": "malicious",
                         "campaign_id": campaign_id, "actor": ip}))

    # 1. validate the stolen key
    add("sts.amazonaws.com", "GetCallerIdentity")
    # 2. enumerate IAM + account
    for name in rng.sample(
            ["GetAccountAuthorizationDetails", "ListUsers", "ListRoles",
             "ListAccessKeys", "ListPolicies"], k=rng.randint(3, 5)):
        add("iam.amazonaws.com", name)
    # 2b. credential-access leg that NO rule covers (shows up as a gap)
    add("ec2.amazonaws.com", "GetPasswordData")
    # 3. storage recon
    add("s3.amazonaws.com", "ListBuckets")
    for _ in range(rng.randint(1, 3)):
        add("s3.amazonaws.com", "GetBucketAcl",
            request_parameters={"bucketName": f"data-{rng.randint(1,99)}"})
    # 4. exfil
    for _ in range(rng.randint(2, 6)):
        add("s3.amazonaws.com", "GetObject", read_only=True,
            request_parameters={"bucketName": f"data-{rng.randint(1,99)}",
                                "key": f"export/{rng.randint(1000,9999)}.sql.gz"})
    # 5. resource abuse (cryptomining) -- the technique that drifts
    if not post_drift:
        add("ec2.amazonaws.com", "RunInstances", read_only=False,
            region=rng.choice(REGIONS_UNUSUAL),
            request_parameters={"instanceType": rng.choice(GPU_INSTANCE_TYPES),
                                "maxCount": rng.randint(5, 20)})
    else:
        # attacker swaps API; the RunInstances rule no longer matches
        add("ec2.amazonaws.com", "CreateFleet", read_only=False,
            region=rng.choice(REGIONS_UNUSUAL),
            request_parameters={"instanceType": rng.choice(GPU_INSTANCE_TYPES),
                                "totalTargetCapacity": rng.randint(5, 20)})
    # 6. persistence (sometimes)
    if rng.random() < 0.6:
        add("iam.amazonaws.com", "CreateAccessKey", read_only=False,
            request_parameters={"userName": user})
    # 6b. privilege escalation (sometimes)
    if rng.random() < 0.35:
        add("iam.amazonaws.com", "AttachUserPolicy", read_only=False,
            request_parameters={"userName": user,
                                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
    # 7. cover tracks (sometimes)
    if rng.random() < 0.4:
        add("cloudtrail.amazonaws.com", "StopLogging", read_only=False,
            request_parameters={"name": "org-trail"})
    return out


# --- benign automation + humans (the source of false positives) -------------
def benign_session(rng: random.Random, start: datetime, acct: str) -> list[tuple[dict, dict]]:
    """A benign session. Some benign activity deliberately trips low-fidelity
    rules (GetCallerIdentity, Describe*, IaC creating users) -> false positives
    that let us grade intel sources honestly."""
    t = start
    out: list[tuple[dict, dict]] = []

    def add(src, name, **kw):
        nonlocal t
        t = t + timedelta(seconds=rng.randint(2, 25))
        ev = make_event(rng, t, acct, src, name, **kw)
        out.append((ev, {"event_id": ev["eventID"], "label": "benign",
                         "campaign_id": None, "actor": ev["sourceIPAddress"]}))

    kind = rng.choices(["ci", "terraform", "autoscale", "human"],
                       weights=[5, 3, 3, 4])[0]
    ip = rng.choice(AUTOMATION_IPS if kind != "human" else BENIGN_IPS)

    if kind == "ci":
        add("sts.amazonaws.com", "GetCallerIdentity", user_name="ci-deployer",
            identity_type="AssumedRole", source_ip=ip, user_agent=UA_CLI)
        for _ in range(rng.randint(2, 5)):
            add("ec2.amazonaws.com", rng.choice(["DescribeInstances", "DescribeImages",
                "DescribeSecurityGroups", "DescribeVolumes"]),
                user_name="ci-deployer", identity_type="AssumedRole",
                source_ip=ip, user_agent=UA_CLI)
        add("s3.amazonaws.com", "GetObject", user_name="ci-deployer",
            identity_type="AssumedRole", source_ip=ip, user_agent=UA_CLI,
            request_parameters={"bucketName": "artifacts", "key": "build/app.zip"})
    elif kind == "terraform":
        add("sts.amazonaws.com", "GetCallerIdentity", user_name="terraform-iac",
            source_ip=ip, user_agent=UA_TERRAFORM)
        if rng.random() < 0.25:   # IaC creating a service user -> trips persistence rule
            add("iam.amazonaws.com", "CreateUser", user_name="terraform-iac",
                source_ip=ip, user_agent=UA_TERRAFORM, read_only=False,
                request_parameters={"userName": f"svc-app-{rng.randint(1,50)}"})
            add("iam.amazonaws.com", "AttachUserPolicy", user_name="terraform-iac",
                source_ip=ip, user_agent=UA_TERRAFORM, read_only=False,
                request_parameters={"userName": f"svc-app-{rng.randint(1,50)}"})
        add("ec2.amazonaws.com", "DescribeVpcs", user_name="terraform-iac",
            source_ip=ip, user_agent=UA_TERRAFORM)
    elif kind == "autoscale":
        add("sts.amazonaws.com", "GetCallerIdentity", user_name="autoscaling",
            identity_type="AssumedRole", source_ip=ip, user_agent=UA_SDK_BOTO)
        add("ec2.amazonaws.com", "RunInstances", user_name="autoscaling",
            identity_type="AssumedRole", source_ip=ip, user_agent=UA_SDK_BOTO,
            read_only=False, request_parameters={
                "instanceType": rng.choice(NORMAL_INSTANCE_TYPES),
                "maxCount": rng.randint(1, 3)})
    else:  # human admin
        mfa = "Yes" if rng.random() < 0.9 else "No"
        add("signin.amazonaws.com", "ConsoleLogin", user_name="admin-user",
            identity_type="IAMUser", source_ip=ip, user_agent=UA_CONSOLE,
            additional_event_data={"MFAUsed": mfa})
        for _ in range(rng.randint(1, 3)):
            add("ec2.amazonaws.com", rng.choice(["DescribeInstances", "DescribeVolumes"]),
                user_name="admin-user", source_ip=ip, user_agent=UA_CONSOLE)
    return out
