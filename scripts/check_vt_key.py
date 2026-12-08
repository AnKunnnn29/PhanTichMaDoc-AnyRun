"""Check that VT_API_KEY works and whether a free key can read sandbox behaviour.

Usage: python scripts/check_vt_key.py [sha256]
Prints HTTP status codes and sandbox names only, never the key.
"""
import os
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = '28c6a16b95f2ac819fcafd58f2d9cc4462450b4e4a8be2dd028fffc3422acd3c'  # redline-0


def main():
    load_dotenv(ROOT / '.env')
    key = os.getenv('VT_API_KEY', '').strip()
    if not key:
        sys.exit('VT_API_KEY is not set in .env')
    sha = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    base = 'https://www.virustotal.com/api/v3/files/' + sha
    for path in ('', '/behaviour_summary', '/behaviours'):
        r = requests.get(base + path, headers={'x-apikey': key}, timeout=30)
        print(f'GET files/<sha>{path or ""}: HTTP {r.status_code}')
        if r.status_code != 200:
            print('  ', r.text[:200])
            continue
        data = r.json().get('data')
        if path == '':
            stats = data['attributes'].get('last_analysis_stats', {})
            print('   detections:', stats.get('malicious'), 'malicious /', sum(stats.values()), 'engines')
        elif path == '/behaviour_summary':
            print('   summary fields:', ', '.join(sorted(k for k, v in data.items() if v)))
        else:
            names = [d['attributes'].get('sandbox_name') for d in data]
            print(f'   {len(names)} sandbox reports:', ', '.join(map(str, names)))


if __name__ == '__main__':
    main()
