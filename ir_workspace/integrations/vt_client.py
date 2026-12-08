"""Read-only client for the VirusTotal API v3 (https://docs.virustotal.com/reference/overview).

Only a SHA256 is ever sent; nothing is uploaded. Needs VT_API_KEY. A free key allows
about 4 requests a minute and 500 a day; fetching one sample costs two requests.
"""
from __future__ import annotations

import os
import re

import requests

from ir_workspace.integrations.vt_report import behaviours_to_reports

API = "https://www.virustotal.com/api/v3"
MAX_RESPONSE_BYTES = 20 * 1024 * 1024
MAX_BEHAVIOURS = 40


class VirusTotalError(Exception):
    def __init__(self, message: str, status: int = 502, code: str = "virustotal_unavailable"):
        super().__init__(message)
        self.status, self.code = status, code


def configured() -> bool:
    return bool(os.getenv("VT_API_KEY", "").strip())


def _get(path: str, params: dict | None = None):
    key = os.getenv("VT_API_KEY", "").strip()
    if not key:
        raise VirusTotalError("Chưa cấu hình VT_API_KEY trong .env", 400, "virustotal_not_configured")
    try:
        response = requests.get(API + path, params=params, headers={"x-apikey": key}, timeout=(5, 40))
    except requests.RequestException as exc:
        raise VirusTotalError("Không kết nối được VirusTotal") from exc
    if response.status_code in (401, 403):
        raise VirusTotalError("VirusTotal từ chối API key", 400, "virustotal_auth_error")
    if response.status_code == 404:
        raise VirusTotalError("VirusTotal chưa có mẫu này", 404, "virustotal_not_found")
    if response.status_code == 429:
        raise VirusTotalError("VirusTotal đang giới hạn số yêu cầu (key miễn phí: 4 lần/phút); thử lại sau",
                              429, "virustotal_rate_limited")
    if response.status_code != 200 or len(response.content) > MAX_RESPONSE_BYTES:
        raise VirusTotalError("VirusTotal trả về phản hồi không dùng được")
    try:
        return response.json()
    except ValueError as exc:
        raise VirusTotalError("VirusTotal trả về dữ liệu không phải JSON") from exc


def fetch_raw(sha256: str) -> tuple[dict, dict]:
    """The file object and its sandbox behaviour reports, as VirusTotal returns them."""
    sha256 = str(sha256).lower().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise VirusTotalError("Cần SHA256 hợp lệ để tra VirusTotal", 400, "invalid_hash")
    file_object = _get("/files/" + sha256)
    behaviours = _get(f"/files/{sha256}/behaviours", {"limit": MAX_BEHAVIOURS})
    return file_object, behaviours


def fetch_reports(sha256: str) -> list[dict]:
    """One pipeline report per dynamic sandbox that ran the file."""
    reports = behaviours_to_reports(*fetch_raw(sha256))
    if not reports:
        raise VirusTotalError("VirusTotal có mẫu này nhưng chưa có báo cáo sandbox chạy mẫu", 404,
                              "virustotal_no_behaviour")
    return reports
