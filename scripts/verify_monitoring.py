"""Проверяет доставку одного отказа SQL в оба потока Loki."""

import json
import os
import subprocess
from collections import Counter
from pathlib import Path
from time import monotonic, sleep
from urllib.parse import urlencode
from urllib.request import urlopen

import psycopg
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]
LOKI_QUERY = 'http://127.0.0.1:13100/loki/api/v1/query_range'
SERVER_PREFIX = 'CONSTRAINT_EVENT '


def latest_wrapped_error(settings):
    with psycopg.connect(
        host='127.0.0.1',
        port=os.getenv('PG_PORT', settings['PG_PORT']),
        dbname='coursework_db',
        user='postgres',
        password=settings['POSTGRES_PASSWORD'],
    ) as conn:
        row = conn.execute("""
            SELECT event_id FROM app_log.constraint_violation_log
            WHERE safe_context ->> 'source' = 'PLpgSQL'
            ORDER BY occurred_at DESC LIMIT 1
        """).fetchone()
    if row is None:
        raise SystemExit('First generate an error through a built-in PL/pgSQL wrapper.')
    return str(row[0])


def server_event_ids():
    raw = subprocess.check_output(
        [
            'docker',
            'compose',
            '--env-file',
            '.env.stand',
            'exec',
            '-T',
            'db',
            'sh',
            '-c',
            'cat /var/lib/postgresql/data/log/*.json',
        ],
        cwd=ROOT,
        text=True,
        encoding='utf-8',
    )
    for marker in ('SECRET_PHONE', 'Private Name', '@test.local', "Robert'); DROP"):
        assert marker not in raw, 'Private input found in PostgreSQL server log'
    for line in raw.splitlines():
        if not line.strip():
            continue
        message = json.loads(line).get('message', '')
        if message.startswith(SERVER_PREFIX):
            yield json.loads(message.removeprefix(SERVER_PREFIX))['event_id']


def wait_for_event(stream, event_id):
    query = f'{{job="{stream}"}} |= "{event_id}"'
    url = LOKI_QUERY + '?' + urlencode({'query': query, 'limit': 1})
    deadline = monotonic() + 30
    while monotonic() < deadline:
        try:
            with urlopen(url, timeout=3) as response:
                if json.load(response)['data']['result']:
                    return
        except (OSError, ValueError):
            pass
        sleep(1)
    raise AssertionError(f'Event not delivered to {stream} within 30 seconds')


def main():
    event_id = latest_wrapped_error(dotenv_values(ROOT / '.env.stand'))
    counts = Counter(server_event_ids())
    assert event_id in counts, 'Event missing from PostgreSQL server log'
    assert all(count == 1 for count in counts.values()), 'Duplicate server events'
    for stream in ('coursework-postgres', 'coursework-sql'):
        wait_for_event(stream, event_id)

    report = {
        'postgres_events': counts.total(),
        'no_duplicate_server_events': True,
        'sensitive_markers_absent': True,
        'correlated_event_id': event_id,
        'loki_delivery': True,
        'application_audit_delivery': True,
    }
    output = ROOT / 'artifacts' / 'monitoring-results.json'
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
