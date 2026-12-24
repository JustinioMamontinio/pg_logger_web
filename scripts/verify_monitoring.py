"""Verify actual server JSON logs and Alloy -> Loki delivery without printing data."""
from pathlib import Path
import json
import subprocess
import time
import urllib.parse
import urllib.request
import sys
from collections import Counter
from dotenv import dotenv_values
import psycopg

root=Path(__file__).resolve().parents[1]
c=dotenv_values(root/'.env.stand')
with psycopg.connect(host='127.0.0.1',port=c['PG_PORT'],dbname='coursework_db',user='postgres',password=c['POSTGRES_PASSWORD']) as conn:
    event_id=str(conn.execute('SELECT event_id FROM app_log.constraint_violation_log ORDER BY occurred_at DESC LIMIT 1').fetchone()[0])
raw=subprocess.check_output(['docker','compose','--env-file','.env.stand','exec','-T','db','sh','-c','cat /var/lib/postgresql/data/log/*.json'],cwd=root,text=True,encoding='utf-8')
assert event_id in raw, 'Event missing from PostgreSQL server log'
for marker in ('SECRET_PHONE','Private Name','@test.local',"Robert'); DROP"):
    assert marker not in raw, 'Private input found in PostgreSQL server log'
events=[json.loads(line) for line in raw.splitlines() if line.strip()]
server_events=[e for e in events if e.get('message','').startswith('CONSTRAINT_EVENT ')]
counts=Counter(json.loads(e['message'].removeprefix('CONSTRAINT_EVENT '))['event_id'] for e in server_events)
assert all(n == 1 for n in counts.values()), 'Duplicate server events for the same operation'
query='{job="coursework-postgres"} |= "'+event_id+'"'
url='http://127.0.0.1:13100/loki/api/v1/query_range?'+urllib.parse.urlencode({'query':query,'limit':10})
found=False
for _ in range(30):
    try:
        result=json.load(urllib.request.urlopen(url,timeout=3))
        found=bool(result['data']['result'])
        if found:
            break
    except (OSError,ValueError):
        pass
    time.sleep(1)
assert found, 'Matching rollback event not delivered to Loki within 30 seconds'
app_url='http://127.0.0.1:13100/loki/api/v1/query_range?'+urllib.parse.urlencode({'query':'{job="coursework-sql"}','limit':1})
assert json.load(urllib.request.urlopen(app_url,timeout=3))['data']['result'], 'Application SQL audit not delivered to Loki'
report={'postgres_events':len(server_events),'no_duplicate_server_events':True,'sensitive_markers_absent':True,'correlated_event_id':event_id,'loki_delivery':True,'application_audit_delivery':True}
(root/'artifacts/monitoring-results.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps(report,indent=2))
