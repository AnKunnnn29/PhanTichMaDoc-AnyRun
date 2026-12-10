"""The results page serves the committed evaluation numbers, and the served file matches what the builder makes."""
import importlib.util
import json
from pathlib import Path

from app import EXPERIMENT_RESULTS, app

ROOT = Path(__file__).resolve().parents[2]


def _builder():
    spec = importlib.util.spec_from_file_location("build_experiment_data", ROOT / "scripts" / "build_experiment_data.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_experiment_api_serves_committed_results():
    body = app.test_client().get("/api/experiment").get_json()
    assert body["ok"]
    data = body["data"]
    assert [c["id"] for c in data["configs"]] == ["rules", "single_shot", "agent"]
    assert data["run"]["provider"] == "deepseek" and data["run"]["cases"] == 2
    agent = next(c for c in data["configs"] if c["id"] == "agent")
    assert agent["severity"]["correct"] == 6 and agent["tokens"]["total"]["calls"] == 247
    assert {row["id"] for row in data["labels"] if row["evaluated"]} == {"wannacry-0", "redline-0"}


def test_served_results_match_the_builder():
    # Regenerate with: python scripts/build_experiment_data.py
    assert json.loads(EXPERIMENT_RESULTS.read_text(encoding="utf-8")) == _builder().build()


def test_experiment_api_reports_missing_data(monkeypatch, tmp_path):
    import app as app_module
    monkeypatch.setattr(app_module, "EXPERIMENT_RESULTS", tmp_path / "missing.json")
    response = app.test_client().get("/api/experiment")
    assert response.status_code == 404 and response.get_json()["ok"] is False


def test_results_page_is_in_the_shell():
    page = app.test_client().get("/experiment")
    assert page.status_code == 200
    assert b'id="page-experiment"' in page.data and b"/static/experiment.js" in page.data
