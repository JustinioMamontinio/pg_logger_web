"""Real PostgreSQL integration tests. Run with scripts/test_stand.py."""
import json
import os
from pathlib import Path
import re
import unittest
from unittest.mock import patch
from uuid import uuid4
from datetime import datetime, timedelta, timezone
import urllib.request
import urllib.parse
import http.cookiejar

import psycopg
from psycopg.types.json import Jsonb
import db
import app as web


class StandTests(unittest.TestCase):
    def setUp(self):
        self.sid = 'test-' + uuid4().hex
        self.email = self.sid + '@test.local'

    def admin(self):
        config = db.db_config()
        config.update(user='postgres', password=os.environ['TEST_ADMIN_PASSWORD'])
        return psycopg.connect(**config, row_factory=psycopg.rows.dict_row)

    def run_query(self, name, params=()):
        return db.execute(name, params, session_id=self.sid)

    def add(self):
        return self.run_query('add_customer', ('Test Customer', self.email, 'SECRET_PHONE'))[0]['id']

    def events(self):
        with self.admin() as conn:
            return conn.execute('SELECT * FROM app_log.constraint_violation_log WHERE session_id=%s ORDER BY occurred_at', (self.sid,)).fetchall()

    def assert_error(self, name, params, state, kind):
        before = len(self.events())
        with self.assertRaises(psycopg.Error) as caught:
            self.run_query(name, params)
        self.assertEqual(caught.exception.sqlstate, state)
        rows = self.events()
        self.assertEqual(len(rows), before+1)
        event = rows[-1]
        self.assertEqual(event['error_type'], kind)
        self.assertEqual(event['database_name'], 'coursework_db')
        self.assertEqual(event['db_user'], 'coursework_app')
        self.assertIsNotNone(event['backend_pid'])
        self.assertEqual(len(event['query_hash']), 64)
        self.assertNotIn(self.email, json.dumps(event, default=str))
        self.assertNotIn('SECRET_PHONE', json.dumps(event, default=str))
        with self.admin() as conn:
            audit = conn.execute('SELECT * FROM app_log.query_log WHERE event_id=%s',(event['event_id'],)).fetchone()
        self.assertFalse(audit['success'])
        self.assertEqual(audit['sqlstate'], state)
        return event

    def test_01_connection_and_crud(self):
        row = self.run_query('health')[0]
        self.assertEqual(row['db_user'], 'coursework_app')
        cid = self.add()
        self.assertTrue(self.run_query('update_customer', (cid,'Updated',self.email,None))[0]['updated'])
        self.assertEqual(self.run_query('customer',(cid,))[0]['full_name'], 'Updated')
        self.run_query('action', ('DELETE',Jsonb({'id':cid})))
        self.assertEqual(self.run_query('customer',(cid,)), [])

    def test_02_unique_survives_rollback(self):
        self.add()
        event = self.assert_error('add_customer', ('Private Name',self.email,'SECRET_PHONE'), '23505', 'UNIQUE')
        self.assertEqual(event['db_role'], 'coursework_executor')
        self.assertIn('PL/pgSQL function',event['exception_context'])
        # PostgreSQL may itself suppress key details when RLS is active.
        self.assertIn(event['detail_text'], (None,'[REDACTED]'))
        with self.admin() as conn:
            self.assertEqual(conn.execute('SELECT count(*) AS n FROM app_data.customers WHERE email=%s',(self.email,)).fetchone()['n'],1)

    def test_03_check(self):
        self.assert_error('add_customer', ('X',self.email,'SECRET_PHONE'), '23514', 'CHECK')

    def test_04_not_null(self):
        self.assert_error('add_customer', (None,self.email,'SECRET_PHONE'), '23502', 'NOT NULL')

    def test_05_foreign_key(self):
        self.assert_error('action', ('RESERVE',Jsonb({'customer_id':-1,'slot':'[2100-01-01,2100-01-02)'})), '23503','FOREIGN KEY')

    def test_06_exclude(self):
        cid = self.add()
        start = datetime(2040,1,1) + timedelta(seconds=cid*10)
        slot = f'[{start.isoformat()},{(start+timedelta(seconds=5)).isoformat()})'
        params = ('RESERVE',Jsonb({'customer_id':cid,'slot':slot}))
        self.run_query('action',params)
        self.assert_error('action',params,'23P01','EXCLUDE')

    def test_07_trigger_one_event(self):
        self.assert_error('add_customer', ('Test', self.sid+'@example.invalid',None),'P1001','TRIGGER')

    def test_08_rls_not_bypassed(self):
        self.assert_error('action', ('INSERT',Jsonb({'full_name':'Test','email':self.email,'owner_role':'someone_else'})), '42501','RLS')
        with self.admin() as conn:
            row = conn.execute("INSERT INTO app_data.customers(full_name,email,owner_role) VALUES ('Hidden',%s,'someone_else') RETURNING id",(self.email,)).fetchone()
        self.assertEqual(self.run_query('customer',(row['id'],)),[])

    def test_09_permission_error(self):
        with patch.dict(db.QUERIES, {'forbidden':('DELETE','DELETE FROM app_log.constraint_violation_log WHERE backend_pid=%s')}):
            self.assert_error('forbidden',(-1,),'42501','ACCESS')

    def test_10_user_exception(self):
        self.assert_error('update_customer',(-1,'Test',self.email,None),'P0002','PL/pgSQL')

    def test_11_unknown_exception(self):
        self.assert_error('action',('RESERVE',Jsonb({'customer_id':'bad','slot':'bad'})),'22P02','UNKNOWN')

    def test_12_procedure_atomicity(self):
        self.assert_error('pair',('First',self.email,'Second',self.email),'23505','UNIQUE')
        with self.admin() as conn:
            self.assertEqual(conn.execute('SELECT count(*) AS n FROM app_data.customers WHERE email=%s',(self.email,)).fetchone()['n'],0)

    def test_13_sql_injection_is_data(self):
        payload = "Robert'); DROP TABLE app_data.customers; --"
        cid = self.run_query('add_customer',(payload,self.email,None))[0]['id']
        self.assertEqual(self.run_query('customer',(cid,))[0]['full_name'],payload)
        with self.admin() as conn:
            audit = conn.execute('SELECT * FROM app_log.query_log WHERE session_id=%s',(self.sid,)).fetchall()
        self.assertNotIn(payload,json.dumps(audit,default=str))

    def test_14_privileges(self):
        with self.admin() as conn:
            row = conn.execute("""SELECT
                has_function_privilege('public','app_data.execute_action(text,jsonb)','EXECUTE') AS public_execute,
                has_table_privilege('coursework_app','app_log.constraint_violation_log','DELETE') AS app_delete,
                has_table_privilege('coursework_logger','app_log.constraint_violation_log','SELECT') AS logger_read,
                (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname='coursework_executor') AS bypass""").fetchone()
        self.assertFalse(any(row.values()))

    def test_15_masking_settings(self):
        with self.admin() as conn:
            conn.execute("UPDATE app_log.settings SET sensitive_fields=array_append(sensitive_fields,'custom_private')")
            result = conn.execute('SELECT app_log.redact_context(%s) AS data',(Jsonb({'email':self.email,'nested':[{'custom_private':'secret','code':123}]}),)).fetchone()['data']
            conn.rollback()
        self.assertEqual(result,{'email':'[REDACTED]','nested':[{'custom_private':'[REDACTED]','code':123}]})

    def test_16_logger_failure_preserves_result(self):
        with patch.dict(os.environ, {'DB_LOG_PASSWORD':'invalid-test-password'}), self.assertLogs('db',level='ERROR'):
            cid = self.add()
        self.assertTrue(cid)
        self.assertIn(self.sid,Path(os.environ['SQL_LOG_PATH']).read_text(encoding='utf-8'))
        with patch.dict(os.environ, {'DB_LOG_PASSWORD':'invalid-test-password'}), self.assertLogs('db',level='ERROR'):
            with self.assertRaises(psycopg.errors.UniqueViolation):
                self.run_query('add_customer',('Test',self.email,None))

    def test_17_analytics_and_filters(self):
        self.add()
        for _ in range(2):
            self.assert_error('add_customer',('Test',self.email,None),'23505','UNIQUE')
        for name in ('by_type','by_user','by_application','by_table','by_constraint','repeated','queries'):
            self.assertTrue(self.run_query(name))
        now=datetime.now(timezone.utc)
        for unit in ('minute','hour','day'):
            rows=self.run_query('timeline',(now-timedelta(hours=1),now,unit))
            self.assertGreaterEqual(sum(row['error_count'] for row in rows),2)
        params=(None,None,None,None,'23505','23505','customers','customers',None,None,'coursework_app','coursework_app',None,None)
        rows=self.run_query('events',params)
        self.assertTrue(rows)
        self.assertTrue(all(r['sqlstate']=='23505' for r in rows))

    def test_18_archive(self):
        eid=uuid4()
        with self.admin() as conn:
            conn.execute("INSERT INTO app_log.constraint_violation_log(event_id,occurred_at,sqlstate) VALUES (%s,now()-interval '90 days','P0001')",(eid,))
            self.assertGreaterEqual(conn.execute("SELECT app_log.archive_before(now()-interval '30 days') AS n").fetchone()['n'],1)
            self.assertTrue(conn.execute('SELECT 1 FROM app_log.log_archive WHERE event_id=%s',(eid,)).fetchone())
            self.assertIsNone(conn.execute('SELECT 1 FROM app_log.constraint_violation_log WHERE event_id=%s',(eid,)).fetchone())
            conn.rollback()  # Administrative test changes are not retained.

    def test_19_web_security_and_validation(self):
        client=web.app.test_client()
        self.assertEqual(client.get('/data').status_code,302)
        self.assertEqual(client.post('/login',data={'username':'admin','password':'bad'}).status_code,400)
        client.get('/login')
        with client.session_transaction() as s:
            token=s['csrf']
        self.assertEqual(client.post('/login',data={'csrf_token':token,'username':'admin','password':'bad'}).status_code,200)
        with client.session_transaction() as s:
            s.update(logged_in=True,session_id=self.sid)
        self.assertEqual(client.get('/logout').status_code,405)
        self.assertEqual(client.get('/customers/999999999/edit').status_code,404)
        self.assertEqual(client.get('/logs?since=not-a-date').status_code,400)
        r=client.post('/connections/add',data={'csrf_token':token,'label':'Название','host':'db','port':'bad','dbname':self.email,'user':'reader','password':'PRIVATE_PASSWORD','sslmode':'prefer'})
        self.assertEqual(r.status_code,200)
        self.assertIn(self.email,r.get_data(as_text=True))
        self.assertNotIn('PRIVATE_PASSWORD',r.get_data(as_text=True))
        with patch('db.execute',side_effect=psycopg.OperationalError('secret failure')):
            with self.assertLogs(web.app.logger,level='ERROR'):
                r=client.get('/logs')
        self.assertEqual(r.status_code,503)
        self.assertNotIn('secret failure',r.get_data(as_text=True))

    def test_20_actual_http_login_and_database(self):
        opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        base=os.environ['TEST_WEB_URL']
        def get(path):
            return opener.open(base+path,timeout=15).read().decode()
        def token(html):
            return re.search(r'name="csrf_token" value="([^"]+)"',html).group(1)
        def post(path,data):
            return opener.open(base+path,urllib.parse.urlencode(data).encode(),timeout=15).read().decode()
        login=get('/login')
        page=post('/login',{'csrf_token':token(login),'username':'admin','password':os.environ['TEST_WEB_PASSWORD']})
        self.assertIn('Базы и таблицы',page)
        path='/data/change?profile=default&schema=app_data&table=customers'
        form=get(path)
        data={'csrf_token':token(form),'profile':'default','schema':'app_data','table':'customers','action':'INSERT',
              'mode_1':'value','value_1':'HTTP Customer','mode_2':'value','value_2':self.email}
        page=post('/data/change',data)
        self.assertIn('Операция выполнена',page)
        form=get(path)
        data['csrf_token']=token(form)
        page=post('/data/change',data)
        self.assertIn('23505',page)
        self.assertIn('UNIQUE',get('/logs?sqlstate=23505'))
        self.assertIn('explorer.insert',get('/queries'))
        self.assertIn('coursework_db',get('/queries'))
        self.assertNotIn('Учебный пример',page)
        self.assertEqual(json.loads(get('/health'))['status'],'ok')

    def test_21_reservation_cannot_reference_hidden_customer(self):
        with self.admin() as conn:
            cid=conn.execute("INSERT INTO app_data.customers(full_name,email,owner_role) VALUES ('Hidden',%s,'someone_else') RETURNING id",(self.email,)).fetchone()['id']
        self.assert_error('action',('RESERVE',Jsonb({'customer_id':cid,'slot':'[2110-01-01,2110-01-02)'})),'23503','FOREIGN KEY')

    def test_22_unknown_operation_redacted_and_idempotent(self):
        event=self.assert_error('action',('SECRET_PHONE',Jsonb({})),'P0001','PL/pgSQL')
        self.assertEqual(event['operation'],'UNKNOWN')
        with self.admin() as conn:
            safe=conn.execute('SELECT to_jsonb(e) AS data FROM app_log.constraint_violation_log e WHERE event_id=%s',(event['event_id'],)).fetchone()['data']
        with db.connect(logger=True) as conn:
            conn.execute('SELECT app_log.persist_event(%s)',(Jsonb(safe),))
            conn.execute('SELECT app_log.persist_event(%s)',(Jsonb(safe),))
        self.assertEqual(len(self.events()),1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
