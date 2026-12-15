"""The web deployment lists the shipped sample cases, opens them into the browser's own case store, and the local
app keeps them out of its real history."""
import gzip
import json

import pytest

from ir_workspace.storage import sample_cases

IDS = {"sample-wannacry-0", "sample-redline-0", "sample-emotet-6", "sample-emotet-7", "sample-emotet-8",
       "sample-redline-6", "sample-redline-7", "sample-redline-8", "sample-redline-9", "sample-redline-10",
       *(f"sample-benign-{name}" for name in ("putty", "notepadpp", "git", "winscp", "keepass", "nodejs", "firefox",
                                               "thunderbird", "wireshark", "python"))}
# Saved analyses of the 15/12 run, as the model produced them (scripts/export_three_config_run.py).
RUN_IDS = {"run-12-15-emotet-8-rules", "run-12-15-emotet-8-single-shot", "run-12-15-emotet-8-agent",
           "run-12-15-emotet-7-single-shot"}


@pytest.fixture
def web(monkeypatch, tmp_path):
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    from app import app
    return app.test_client()


def test_web_history_lists_every_sample_case(web):
    items = web.get("/api/history/local").get_json()["items"]
    samples = {item["id"]: item for item in items if item.get("sample")}
    assert set(samples) == IDS | RUN_IDS
    assert {i["id"] for i in samples.values() if i.get("run_label")} == RUN_IDS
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


def test_sample_is_plain_json_when_gzip_is_not_accepted(web):
    response = web.get("/api/history/local/sample-redline-0")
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
    listed = sample_cases.list_samples()
    assert sum(1 for i in listed if i.get("sample")) == len(IDS | RUN_IDS) and sum(1 for i in listed if i.get("archived")) == _history_count()


def test_shipped_files_carry_no_local_path():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    folders = (sample_cases.SAMPLE_DIR, sample_cases.HISTORY_DIR, sample_cases.RUN_DIR)
    for path in [p for folder in folders for p in folder.iterdir()]:
        text = gzip.decompress(path.read_bytes()).decode("utf-8") if path.suffix == ".gz" else path.read_text(encoding="utf-8")
        assert str(root) not in text and str(root).replace("\\", "\\\\") not in text and str(Path.home()).replace("\\", "\\\\") not in text, path.name


def test_run_cases_open_as_the_model_left_them(web):
    agent = web.get("/api/history/local/run-12-15-emotet-8-agent").get_json()["data"]
    assert agent["case_id"] == "run-12-15-emotet-8-agent"
    assert agent["case_agent"]["mode"] == "llm" and agent["case_agent"]["steps_used"] == 13
    rejected = web.get("/api/history/local/run-12-15-emotet-7-single-shot").get_json()["data"]["case_agent"]
    assert rejected["mode"] == "fallback" and rejected["tool_trace"][0]["status"] == "rejected"
    assert web.get("/api/cases/run-12-15-emotet-8-agent").status_code == 200


def _history_count():
    return len(json.loads((sample_cases.HISTORY_DIR / "index.json").read_text(encoding="utf-8")))


def test_web_history_lists_the_local_snapshot_newest_first(web):
    items = web.get("/api/history/local", headers={"Accept-Encoding": "gzip"})
    body = json.loads(gzip.decompress(items.data)) if items.headers.get("Content-Encoding") == "gzip" else items.get_json()
    archived = [i for i in body["items"] if i.get("archived")]
    assert len(archived) == _history_count() > 0
    times = [str(i["created_at"])[:19] for i in body["items"]]
    assert times == sorted(times, reverse=True)
    assert all("payload" not in i for i in archived)


def test_every_archived_entry_opens(web):
    index = json.loads((sample_cases.HISTORY_DIR / "index.json").read_text(encoding="utf-8"))
    for entry in index:
        response = web.get("/api/history/local/" + entry["id"])
        assert response.status_code == 200, entry["id"]
        assert response.get_json()["data"]["case_id"] == entry["id"]
    # The newest entries use the current format, so they go to the case store for review.
    assert web.get("/api/cases/" + index[-1]["id"]).status_code == 200


def test_export_renames_cases_and_refuses_local_paths():
    import importlib.util
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("export_local_history", root / "scripts" / "export_local_history.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    entries = [{"id": "b", "created_at": "2026-12-02T10:00:00", "source": "import", "payload": {"case_id": "case-xxxx", "note": "case-xxxx"}},
               {"id": "a", "created_at": "2026-12-01T10:00:00", "source": "demo:wannacry", "payload": {"case_id": "case-yyyy"}}]
    (first, p1), (second, p2) = module.export(entries)
    assert (first["id"], second["id"]) == ("history-001", "history-002")
    assert p1["case_id"] == "history-001" and p1["analysis_fingerprint"] == "history-001"
    assert p2["note"] == "history-002" and first["archived"] and first["source"] == "demo:wannacry"
    assert p1["case_id"] == "history-001" and p2["case_id"] == "history-002"
    with pytest.raises(SystemExit):
        module.export([{"created_at": "x", "payload": {"case_id": "c", "path": str(root)}}])
