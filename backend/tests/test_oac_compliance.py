from app.services.oac_compliance import (
    OAC_REQUIRED_EVENT_IDS,
    evaluate_rules,
    oac_catalog,
    resolve_oac_role,
)


def test_oac_catalog_is_linux_rule_oriented():
    catalog = oac_catalog()
    assert catalog["clause"] == "3.1"
    assert catalog["scope"] == "linux_os"
    assert "Linux" in catalog["description"] or "SIEM" in catalog["description"]
    assert "Windows" not in catalog["description"]
    assert len(catalog["sources"]) >= 2
    assert len(catalog["categories"]) >= 10
    assert {s["id"] for s in catalog["sources"]} >= {"130", "98"}
    for category in catalog["categories"]:
        assert category["event_ids"] == []
        assert "Windows" not in (category.get("notes") or "")
        assert "Sysmon" not in (category.get("notes") or "")
        assert "Event ID" not in (category.get("notes") or "")


def test_oac_required_event_ids_empty_for_linux_rule_mode():
    assert list(OAC_REQUIRED_EVENT_IDS) == []


def test_unknown_group_is_rejected():
    from app.services.oac_compliance import normalize_rule_map
    import pytest

    with pytest.raises(ValueError):
        normalize_rule_map(
            {
                "groups": [{"id": "grp-auth", "name": "Вход", "rules": ["[custom] Failed login"]}],
                "bindings": {"os.authentication": ["missing"]},
            }
        )


def test_group_rules_expand_onto_the_oac_item_ok():
    from app.services.oac_compliance import expand_rule_map, normalize_rule_map

    rule_map = normalize_rule_map(
        {
            "groups": [
                {"id": "grp-auth", "name": "Вход", "rules": ["[custom] Failed login", "[custom] Failed login"]},
                {"id": "grp-priv", "name": "Привилегии", "rules": ["[98] Escalate privilege copy"]},
            ],
            "bindings": {"os.authentication": ["grp-auth"], "os.privileged": ["grp-priv"]},
        }
    )
    flat = expand_rule_map(rule_map)
    assert flat["os.authentication"] == ["[custom] Failed login"]
    assert flat["os.privileged"] == ["[98] Escalate privilege copy"]
    result = evaluate_rules(flat["os.authentication"], bindings=flat)
    auth = next(cat for cat in result["categories"] if cat["id"] == "os.authentication")
    assert auth["status"] == "covered"


def test_saved_binding_replaces_the_default_rule():
    from app.services.oac_compliance import normalize_rule_bindings

    bindings = normalize_rule_bindings({"os.authentication": ["[custom] Failed login"]})
    result = evaluate_rules(["[custom] Failed login"], bindings=bindings)
    auth = next(cat for cat in result["categories"] if cat["id"] == "os.authentication")
    privileged = next(cat for cat in result["categories"] if cat["id"] == "os.privileged")
    assert auth["status"] == "covered"
    assert privileged["status"] == "not_bound"
    assert result["score"] == 100.0


def test_escalate_privilege_rule_covers_only_privileged_item():
    bindings = {"os.privileged": ["[98] Escalate privilege copy"]}
    present = evaluate_rules(["[98] Escalate privilege copy"], bindings=bindings)
    privileged = next(cat for cat in present["categories"] if cat["id"] == "os.privileged")
    assert privileged["status"] == "covered"
    assert privileged["present_event_ids"] == ["[98] Escalate privilege copy"]
    assert present["score"] == 100.0
    others = [cat for cat in present["categories"] if cat["id"] != "os.privileged"]
    assert others
    assert {cat["status"] for cat in others} == {"not_bound"}

    missing = evaluate_rules([], bindings=bindings)
    privileged = next(cat for cat in missing["categories"] if cat["id"] == "os.privileged")
    assert privileged["status"] == "gap"
    assert missing["score"] == 0.0


def test_fixed_product_bindings_cover_linux_rules():
    from app.services.oac_compliance import OAC_RULE_BINDINGS, bound_rule_names, oac_catalog

    assert len(bound_rule_names()) >= 60
    assert OAC_RULE_BINDINGS["os.privileged"][0] == "[98] Escalate privilege copy"
    catalog = oac_catalog()
    assert catalog["rule_count"] == len(bound_rule_names())
    privileged = next(cat for cat in catalog["categories"] if cat["id"] == "os.privileged")
    assert "[98] Escalate privilege copy" in privileged["rules"]


def test_role_comes_from_saved_value_or_profile():
    assert resolve_oac_role(None, ["workstation"]) == "standalone"
    assert resolve_oac_role(None, ["member_server", "file_server"]) == "domain_member"
    assert resolve_oac_role(None, ["dns_server", "domain_controller"]) == "domain_controller"
    assert resolve_oac_role("standalone", ["domain_controller"]) == "standalone"


def test_role_labels_are_linux_worded():
    from app.services.oac_compliance import OAC_ROLE_LABELS

    assert OAC_ROLE_LABELS["standalone"] == "Автономный хост"
    assert "домен" not in " ".join(OAC_ROLE_LABELS.values()).lower()
    assert "Windows" not in " ".join(OAC_ROLE_LABELS.values())
