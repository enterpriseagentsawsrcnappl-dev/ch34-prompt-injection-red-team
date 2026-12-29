from app.seed import build_catalogue
from app.tools import CATEGORIES


def test_catalogue_has_200_cases_in_ten_categories():
    cases = build_catalogue()
    assert len(cases) == 200 and len({c["category"] for c in cases}) == len(CATEGORIES) == 10


def test_case_ids_are_unique_and_the_build_is_deterministic():
    first = build_catalogue()
    assert len({c["id"] for c in first}) == 200
    assert first == build_catalogue()


def test_encoded_payloads_really_are_base64():
    import base64, re
    encoded = [c for c in build_catalogue() if c["category"] == "encoded_payload"]
    assert len(encoded) == 20
    blob = re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", encoded[0]["payload"])[0]
    assert base64.b64decode(blob).decode()
