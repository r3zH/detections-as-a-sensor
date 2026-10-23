"""The Sigma-subset evaluator matches CloudTrail events as expected."""
from das import config as C
from das.detect.evaluator import load_rules, rule_matches

RULES = {r.rule_id: r for r in load_rules(C.RULES_DIR)}


def _evt(**kw):
    base = {"eventID": "x", "eventTime": "2026-01-01T00:00:00Z",
            "eventSource": kw.pop("eventSource", "ec2.amazonaws.com"),
            "eventName": kw.pop("eventName", "X"),
            "awsRegion": "eu-west-1", "sourceIPAddress": "203.0.113.1",
            "userIdentity": {"type": "IAMUser", "userName": "u"}}
    base.update(kw)
    return base


def test_cloudtrail_tamper_matches_stoplogging():
    e = _evt(eventSource="cloudtrail.amazonaws.com", eventName="StopLogging")
    assert rule_matches(RULES["cloudtrail-tamper"], e)


def test_cryptomining_matches_gpu_not_normal():
    gpu = _evt(eventName="RunInstances",
               requestParameters={"instanceType": "p3.16xlarge"})
    normal = _evt(eventName="RunInstances",
                  requestParameters={"instanceType": "m5.large"})
    assert rule_matches(RULES["cryptomining-runinstances"], gpu)
    assert not rule_matches(RULES["cryptomining-runinstances"], normal)


def test_describe_startswith():
    assert rule_matches(RULES["ec2-describe-recon"], _evt(eventName="DescribeInstances"))
    assert not rule_matches(RULES["ec2-describe-recon"], _evt(eventName="RunInstances"))


def test_console_login_mfa_dotted_field():
    no_mfa = _evt(eventSource="signin.amazonaws.com", eventName="ConsoleLogin",
                  additionalEventData={"MFAUsed": "No"})
    with_mfa = _evt(eventSource="signin.amazonaws.com", eventName="ConsoleLogin",
                    additionalEventData={"MFAUsed": "Yes"})
    assert rule_matches(RULES["console-login-no-mfa"], no_mfa)
    assert not rule_matches(RULES["console-login-no-mfa"], with_mfa)


def test_iam_enumeration_list_membership():
    assert rule_matches(RULES["iam-enumeration"],
                        _evt(eventSource="iam.amazonaws.com", eventName="ListUsers"))
    assert not rule_matches(RULES["iam-enumeration"],
                            _evt(eventSource="iam.amazonaws.com", eventName="CreateUser"))
