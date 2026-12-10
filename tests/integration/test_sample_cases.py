"""The web deployment lists the shipped sample cases, opens them into the browser's own case store, and the local
app keeps them out of its real history."""
import gzip
import json

import pytest

from ir_workspace.storage import sample_cases

IDS = {"sample-wannacry-0", "sample-redline-0", "sample-emotet-6", "sample-emotet-7", "sample-emotet-8",
       "sample-redline-6", "sample-redline-7", "sample-redline-8", "sample-redline-9", "sample-redline-10"}


@pytest.fixture
def web(monkeypatch, tmp_path):
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    from app import app
    return app.test_client()


def test_web_history_lists_every_sample_case(web):
    items = web.get("/api/history/local").get_json()["items"]
    samples = {item["id"]: item for item in items if item.get("sample")}
    assert set(samples) == IDS
    wannacry = samples["sample-wannacry-0"]
    assert wannacry["malware_name"] == "WannaCry" and wannacry["summary"]["source"] == "sample:wannacry-0"
    assert "payload" not in wannacry


def test_opening_a_sample_saves_it_for_review_and_compresses_large_cases(web):
    response = web.get("/api/history/local/sample-redline-8", headers={"Accept-Encoding": "gzip"})
    assert response.status_code == 200 and response.headers["Content-Encoding"] == "gzip"
    assert len(response.data) < 4_500_000  # Vercel's response limit
    data = json.loads(gzip.decompress(response.data))["data"]
    assert data["case_id"] == "sample-redline-8"
    assert all(src.get("content_omitted") for src in data["evidence_bundle"]["sources"])
    # Saved in this browser's store: the case page and reviews find it.
    assert web.get("/api/cases/sample-redline-8").status_code == 200


def test_small_sample_is_plain_json(web):
    response = web.get("/api/history/local/sample-redline-0", headers={"Accept-Encoding": "gzip"})
    assert "Content-Encoding" not in response.headers
    assert response.get_json()["data"]["threat"]["threat_name"] == "RedLine Stealer"


def test_unknown_or_traversing_ids_are_not_samples(web):
    for item_id in ("sample-nope", "../index", "sample-../../app"):
        assert web.get("/api/history/local/" + item_id).status_code == 404


def test_local_app_does_not_list_samples(monkeypatch):
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.delenv("IR_SAMPLE_CASES", raising=False)
    assert sample_cases.list_samples() == [] and sample_cases.load_sample("sample-redline-0") is None
    monkeypatch.setenv("IR_SAMPLE_CASES", "1")
    assert len(sample_cases.list_samples()) == len(IDS)


def test_sample_files_carry_no_local_path():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    for path in sample_cases.SAMPLE_DIR.iterdir():
        text = gzip.decompress(path.read_bytes()).decode("utf-8") if path.suffix == ".gz" else path.read_text(encoding="utf-8")
        assert str(root) not in text and str(root).replace("\\", "\\\\") not in text and str(Path.home()).replace("\\", "\\\\") not in text, path.name
