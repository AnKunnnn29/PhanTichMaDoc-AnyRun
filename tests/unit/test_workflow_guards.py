import pytest

from ir_workspace.analysis.incident_response import IncidentResponseGenerator
from ir_workspace.core.validation import ValidationError, validate_report


def test_hunting_hashes_use_matching_columns_and_names(sample_analysis_result):
    sample_analysis_result.iocs.file_hashes = [{"md5": "a" * 32}, {"sha256": "b" * 64}]
    sample_analysis_result.iocs.filenames = [r"C:\Temp\sample.exe"]
    hunts = IncidentResponseGenerator()._build_scope_hunting(sample_analysis_result)
    query = next(h["query"] for h in hunts if "DeviceFileEvents" in h["query"])
    assert 'MD5 in ("' + 'a' * 32 + '")' in query
    assert 'SHA256 in ("' + 'b' * 64 + '")' in query
    assert 'FileName in ("sample.exe")' in query


@pytest.mark.parametrize("content", [{"dropped": [{"hashes": []}]}, {"processes": [{"scores": []}]},
                                    {"processes": [{"scores": {"verdict": []}}]}, {"registry": [{"key": {}}]}])
def test_malformed_nested_report_rejected(content):
    with pytest.raises(ValidationError):
        validate_report({"data": {"content": content}}, {})
