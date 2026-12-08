"""Collect MalwareBazaar vendor_intel for the evaluation cases and candidates.

vendor_intel holds what other sandboxes and vendors (Triage, CAPE, Intezer,
ReversingLabs, FileScan-IO, vxCube, ...) say about the same SHA256. It is
verdict/family only, not behaviour, so it backs the family-identification
dimension, not IOC or ATT&CK scoring.

Usage: python scripts/collect_vendor_intel.py [dataset_dir]
Writes <dataset_dir>/vendor_intel.json (raw entries, kept as evidence) and
<dataset_dir>/results/vendor_intel.md (one row per sample).
"""
import csv
import json
import os
import sys
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ir_workspace.integrations.hash_lookup import ENDPOINT, vendor_verdicts  # noqa: E402


def samples(dataset):
    manifest = json.loads((dataset / 'manifest.json').read_text(encoding='utf-8'))
    for case in manifest['cases']:
        yield case['id'], case['sample_sha256'], 'case'
    by_task = {}
    with open(ROOT / 'reports/evaluation/candidates.csv', encoding='utf-8-sig') as f:
        for row in csv.DictReader(f):
            by_task[row['anyrun_url'].rstrip('/').rsplit('/', 1)[-1]] = row['sha256']
    screening = json.loads((dataset / 'candidate_screening.json').read_text(encoding='utf-8'))
    for cand in screening['candidates']:
        yield cand['id'], by_task[cand['task']], 'candidate'


def fetch(key, sha256):
    r = requests.post(ENDPOINT, headers={'Auth-Key': key}, timeout=(5, 30),
                      data={'query': 'get_info', 'hash': sha256})
    r.raise_for_status()
    body = r.json()
    if body.get('query_status') != 'ok':
        return {'query_status': body.get('query_status')}
    row = body['data'][0]
    return {'query_status': 'ok', 'signature': row.get('signature'), 'tags': row.get('tags'),
            'vendor_intel': row.get('vendor_intel') or {}}


def main():
    dataset = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'datasets/eval-2026-12'
    load_dotenv(ROOT / '.env')
    key = os.getenv('MALWAREBAZAAR_AUTH_KEY', '').strip()
    if not key:
        sys.exit('MALWAREBAZAAR_AUTH_KEY is not set')
    out = {'retrieved_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
           'source': ENDPOINT + ' get_info', 'samples': []}
    lines = ['# MalwareBazaar vendor_intel', '',
             f"Lấy lúc {out['retrieved_at']}. Chỉ là verdict/họ do từng vendor công bố, không phải hành vi.", '',
             '| Mẫu | Loại | Tag MalwareBazaar | Số vendor | Nhận định theo vendor |', '|---|---|---|---|---|']
    for sample_id, sha256, kind in samples(dataset):
        result = fetch(key, sha256)
        out['samples'].append({'id': sample_id, 'kind': kind, 'sha256': sha256, **result})
        rows = vendor_verdicts(result.get('vendor_intel', {}))
        cells = '; '.join(f"{v['vendor']}: {v['family'] or '-'} ({v['verdict'] or v['score'] or '-'})" for v in rows)
        lines.append(f"| {sample_id} | {kind} | {result.get('signature') or result['query_status']} "
                     f"| {len(rows)} | {cells.replace('|', '/') or '-'} |")
        print(sample_id, result['query_status'], len(rows))
        time.sleep(1)
    (dataset / 'vendor_intel.json').write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    (dataset / 'results/vendor_intel.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
