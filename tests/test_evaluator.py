"""The Sigma-subset evaluator matches CloudTrail events as expected."""
import pytest

from das import config as C
from das.detect.evaluator import SigmaRule, load_rules, rule_matches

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


def _condition_rule(condition, **selections):
    return SigmaRule(
        rule_id="condition-test",
        title="Condition test",
        detection={**selections, "condition": condition},
        condition=condition,
    )


def test_sigma_numeric_of_quantifier():
    event = _evt(eventName="RunInstances")
    rule = _condition_rule(
        "2 of sel_*",
        sel_a={"eventName": "RunInstances"},
        sel_b={"eventSource": "ec2.amazonaws.com"},
        sel_c={"eventName": "StopLogging"},
    )
    assert rule_matches(rule, event)


def test_sigma_all_of_them_quantifier():
    event = _evt(eventName="RunInstances")
    rule = _condition_rule(
        "all of them",
        sel_a={"eventName": "RunInstances"},
        sel_b={"eventSource": "ec2.amazonaws.com"},
    )
    assert rule_matches(rule, event)


def test_sigma_condition_rejects_malformed_or_trailing_tokens():
    event = _evt(eventName="RunInstances")
    malformed = _condition_rule(
        "(sel_a",
        sel_a={"eventName": "RunInstances"},
    )
    with pytest.raises(ValueError, match="Unclosed parenthesis"):
        rule_matches(malformed, event)

    trailing = _condition_rule(
        "sel_a unexpected",
        sel_a={"eventName": "RunInstances"},
    )
    with pytest.raises(ValueError, match="Unexpected token"):
        rule_matches(trailing, event)

    incomplete = _condition_rule(
        "sel_a and",
        sel_a={"eventName": "RunInstances"},
    )
    with pytest.raises(ValueError, match="Unexpected end"):
        rule_matches(incomplete, event)


def test_sigma_all_quantifier_does_not_match_an_empty_selection_set():
    rule = _condition_rule(
        "all of missing_*",
        sel_a={"eventName": "RunInstances"},
    )
    assert not rule_matches(rule, _evt(eventName="RunInstances"))


@pytest.mark.parametrize("condition", ["0 of them", "2 of", "missing_selection"])
def test_sigma_rejects_invalid_quantifiers_and_unknown_selections(condition):
    rule = _condition_rule(
        condition,
        sel_a={"eventName": "RunInstances"},
    )
    with pytest.raises(ValueError):
        rule_matches(rule, _evt(eventName="RunInstances"))


def test_sigma_unknown_modifier_fails_explicitly():
    rule = _condition_rule(
        "selection",
        selection={"eventName|unsupported": "RunInstances"},
    )
    with pytest.raises(ValueError, match="Unsupported Sigma modifier"):
        rule_matches(rule, _evt(eventName="RunInstances"))


def test_rule_loader_rejects_malformed_and_duplicate_rule_ids(tmp_path):
    empty = tmp_path / "empty-rules"
    empty.mkdir()
    with pytest.raises(ValueError, match="No .yml detection rules"):
        load_rules(empty)

    malformed = tmp_path / "malformed"
    malformed.mkdir()
    (malformed / "bad.yml").write_text("title: Missing detection\n")
    with pytest.raises(ValueError, match="missing detection section"):
        load_rules(malformed)

    duplicates = tmp_path / "duplicates"
    duplicates.mkdir()
    rule = (
        "id: duplicate-id\n"
        "title: Duplicate\n"
        "detection:\n"
        "  selection:\n"
        "    eventName: RunInstances\n"
        "  condition: selection\n"
    )
    (duplicates / "one.yml").write_text(rule)
    (duplicates / "two.yml").write_text(rule)
    with pytest.raises(ValueError, match="Duplicate rule id"):
        load_rules(duplicates)


@pytest.mark.parametrize(
    ("field", "target", "event_value", "expected"),
    [
        ("eventName|contains", "stance", "RunInstances", True),
        ("eventName|endswith", "Instances", "RunInstances", True),
        ("eventName|re", "^Run.*ces$", "RunInstances", True),
        ("eventName", "RunInstan?es", "RunInstances", True),
        ("eventName", "Run*", "RunInstances", True),
        ("eventName|all", ["Run*", "*Instances"], "RunInstances", True),
        ("eventName|all", ["Run*", "Stop*"], "RunInstances", False),
    ],
)
def test_sigma_subset_modifiers(field, target, event_value, expected):
    rule = _condition_rule("selection", selection={field: target})
    assert rule_matches(rule, _evt(eventName=event_value)) is expected
