from fastapi.testclient import TestClient
from hypothesis import given
from hypothesis import strategies as st

from src.app import app
from src.db import get_findings, get_metrics, upsert_finding
from src.scanner import mask_secret, scan_text, shannon_entropy

client = TestClient(app)


def test_detects_aws_and_github_keys_and_masks():
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_gh = "ghp_" + "9x8K2mPq7vL4rT1wZ6cN3bY5"
    findings = scan_text(f"AWS={fake_aws}\nGH={fake_gh}\n")
    rules = {f["rule"] for f in findings}
    assert "AWS Access Key" in rules
    assert "GitHub Token" in rules
    for f in findings:
        assert fake_aws not in f["masked_value"]
        assert fake_gh not in f["masked_value"]


def test_detects_high_entropy_secret():
    token = "q9Z8mK2pX7vL4rT1wN6cB3yF5hJ8dG2s"
    findings = scan_text(f"CUSTOM_SECRET={token}")
    assert any(f["rule"] == "High-Entropy Secret" for f in findings)


def test_clean_text_returns_empty():
    assert scan_text("PORT=8000\nDEBUG=false\nHELLO=world") == []


def test_sqlite_deduplication_by_sha256(tmp_path):
    db_file = tmp_path / "test_leak.db"
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    finding = scan_text(f"KEY={fake_aws}")[0]

    assert upsert_finding(finding, source="ci", db_path=db_file) is True
    assert upsert_finding(finding, source="ci", db_path=db_file) is False

    metrics = get_metrics(db_path=db_file)
    assert metrics["unique_secrets"] == 1
    assert metrics["total_hits"] == 2
    assert len(get_findings(db_path=db_file)) == 1


def test_api_health_and_scan(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    res = client.post("/scan", json={"text": f"KEY={fake_aws}", "source": "pytest"})
    assert res.status_code == 200
    body = res.json()
    assert body["findings_count"] == 1
    assert fake_aws not in str(body)


@given(st.text(max_size=300))
def test_scan_never_crashes_on_random_text(raw_text):
    result = scan_text(raw_text)
    assert isinstance(result, list)


@given(st.text(min_size=8, max_size=80))
def test_mask_never_exposes_full_secret(secret):
    masked = mask_secret(secret)
    assert len(masked) == len(secret)
    assert "*" in masked


@given(st.text(max_size=120))
def test_entropy_is_non_negative(value):
    assert shannon_entropy(value) >= 0.0

def test_signature_and_entropy_overlap_only_count_once():
    token = "sk-" + "abcdefghijklmnopqrstuvwx"
    row = scan_text("OPENAI_API_KEY=" + token)
    assert len(row) == 1
    assert row[0]["sha256_hash"] == scan_text(token)[0]["sha256_hash"]
