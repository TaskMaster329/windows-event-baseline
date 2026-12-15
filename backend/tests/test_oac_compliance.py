from app.services.oac_compliance import OAC_REQUIRED_EVENT_IDS, evaluate_detected, oac_catalog

EXPECTED_EVENT_IDS = [
    4609,
    4826,
    12,
    13,
    41,
    1074,
    6005,
    6006,
    6008,
    4688,
    4689,
    1,
    6416,
    1033,
    1034,
    11707,
    11728,
    4624,
    4625,
    4634,
    4647,
    21,
    25,
    4771,
    4776,
    4778,
    4779,
    4672,
    4673,
    4720,
    4722,
    4726,
    4738,
    4725,
    4740,
    4723,
    4724,
    4741,
    4728,
    4732,
    4756,
    4656,
    4674,
    4698,
    4699,
    4700,
    4701,
    4702,
    7045,
    4697,
    7000,
    7001,
    7009,
    7011,
    7023,
    7031,
    7034,
    7036,
    5447,
    4946,
    4947,
    4948,
    4949,
    4950,
    4954,
    4956,
    4957,
    4958,
    4819,
    4719,
    6144,
    6145,
    22,
]


def test_oac_catalog_has_sources_and_categories():
    catalog = oac_catalog()
    assert catalog["clause"] == "3.1"
    assert len(catalog["sources"]) >= 2
    assert len(catalog["categories"]) >= 10
    assert {s["id"] for s in catalog["sources"]} >= {"130", "98"}


def test_oac_required_event_ids_match_customer_list():
    assert list(OAC_REQUIRED_EVENT_IDS) == EXPECTED_EVENT_IDS


def test_evaluate_detected_all_gap_when_empty():
    result = evaluate_detected([])
    assert result["covered_count"] == 0
    assert result["gap_count"] == result["category_count"]
    assert result["score"] == 0.0


def test_evaluate_detected_covers_auth_category():
    result = evaluate_detected([4624, 4625, 4672, 4720])
    by_id = {c["id"]: c for c in result["categories"]}
    assert by_id["os.authentication"]["status"] == "covered"
    assert by_id["os.privileged"]["status"] == "covered"
    assert by_id["os.account_mgmt"]["status"] == "covered"
    assert by_id["os.dns"]["status"] == "gap"
    assert result["covered_count"] >= 3
    assert result["present_event_count"] == 4
    assert result["score"] == round(100.0 * 4 / result["required_event_count"], 2)
    assert result["score"] < round(100.0 * result["covered_count"] / result["category_count"], 2)


def test_full_customer_list_covers_all_categories():
    result = evaluate_detected(EXPECTED_EVENT_IDS)
    assert result["gap_count"] == 0
    assert result["covered_count"] == result["category_count"]
    assert result["score"] == 100.0
