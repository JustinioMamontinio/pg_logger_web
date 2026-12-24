import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import uuid4
import psycopg
from psycopg import sql
import db
import explorer
import app


class ExplorerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.database='explorer_test_'+uuid4().hex[:10]
        cls.admin=db.db_config()
        cls.admin.update(user='postgres',password=os.environ['TEST_ADMIN_PASSWORD'])
        with psycopg.connect(**cls.admin,autocommit=True) as conn:
            conn.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(cls.database)))
        cls.target={**cls.admin,'dbname':cls.database}
        with psycopg.connect(**cls.target) as conn:
            conn.execute('''CREATE TABLE public.inventory (
                site text, code integer, title text NOT NULL, amount numeric(12,2) DEFAULT 0 CHECK(amount>=0),
                enabled boolean DEFAULT true, payload jsonb, labels text[], day date,
                calculated text GENERATED ALWAYS AS (title || '!') STORED,
                PRIMARY KEY(site,code));
                CREATE TABLE public.no_key (note text);
                CREATE TABLE public."odd%;table" (id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "quoted% column" text);
                GRANT USAGE ON SCHEMA public TO coursework_app;
                GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO coursework_app;
                GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO coursework_app;''')
        cls.path=Path(__file__).resolve().parents[1]/'artifacts/test-connections.json'
        cfg=db.db_config()
        cls.path.write_text(json.dumps({'external':{k:v for k,v in {**cfg,'dbname':cls.database}.items() if k in ('host','port','dbname','user','password')}}))
        cls.env=patch.dict(os.environ,{'DB_PROFILES_FILE':str(cls.path)})
        cls.env.start()

    @classmethod
    def tearDownClass(cls):
        cls.env.stop()
        cls.path.unlink(missing_ok=True)
        with psycopg.connect(**cls.admin,autocommit=True) as conn:
            conn.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(cls.database)))

    def info(self,table='inventory'):
        return explorer.metadata('external','public',table)

    def test_crud_types_defaults_composite_key(self):
        info=self.info()
        self.assertEqual(info['keys'],['site','code'])
        explorer.mutate('external',info,'INSERT',{'site':'north','code':'1','title':'Product','payload':'{"x":1}','labels':'{a,b}','day':'2026-12-24'})
        row=explorer.rows('external',info)[0]
        self.assertEqual(row['amount'],'0.00')
        self.assertEqual(row['calculated'],'Product!')
        explorer.mutate('external',info,'UPDATE',{'title':'Updated','payload':None},{'site':'north','code':'1'},row[info['version_alias']])
        with self.assertRaises(psycopg.errors.SerializationFailure):
            explorer.mutate('external',info,'UPDATE',{'title':'Stale'},{'site':'north','code':'1'},row[info['version_alias']])
        row=explorer.rows('external',info)[0]
        self.assertIsNone(row['payload'])
        explorer.mutate('external',info,'DELETE',{}, {'site':'north','code':'1'},row[info['version_alias']])

    def test_errors_audited_outside_target(self):
        sid='external-'+uuid4().hex
        with self.assertRaises(psycopg.errors.CheckViolation):
            explorer.mutate('external',self.info(),'INSERT',{'site':'bad','code':'2','title':'PRIVATE_VALUE','amount':'-1'},sid=sid)
        with psycopg.connect(**self.admin) as conn:
            row=conn.execute('SELECT database_name,sqlstate,detail_text FROM app_log.constraint_violation_log WHERE session_id=%s',(sid,)).fetchone()
        self.assertEqual(row[0],self.database)
        self.assertEqual(row[1],'23514')
        self.assertNotIn('PRIVATE_VALUE',str(row))
        with psycopg.connect(**self.target) as conn:
            self.assertIsNone(conn.execute("SELECT to_regnamespace('app_log')").fetchone()[0])

    def test_quoted_identifiers_and_generated_protection(self):
        info=self.info('odd%;table')
        explorer.mutate('external',info,'INSERT',{'quoted% column':"'); DROP TABLE inventory; --"})
        self.assertEqual(len(explorer.rows('external',info)),1)
        with self.assertRaises(ValueError):
            explorer.mutate('external',info,'INSERT',{'id':'99'})
        with self.assertRaises(LookupError):
            self.info('inventory; DROP TABLE inventory')

    def test_no_primary_key_read_and_insert_only(self):
        info=self.info('no_key')
        explorer.mutate('external',info,'INSERT',{'note':'visible'})
        self.assertFalse(info['editable'])
        with self.assertRaises(ValueError):
            explorer.mutate('external',info,'DELETE',{})

    def test_dynamic_web_forms_and_csrf(self):
        client=app.app.test_client()
        with client.session_transaction() as s:
            s.update(logged_in=True,session_id='explorer-web',csrf='test-token')
        response=client.get('/data?profile=external&schema=public&table=inventory')
        self.assertEqual(response.status_code,200)
        self.assertIn('calculated',response.get_data(as_text=True))
        args={'profile':'external','schema':'public','table':'inventory','action':'INSERT'}
        self.assertEqual(client.post('/data/change',data=args).status_code,400)
        response=client.get('/data/change',query_string=args)
        self.assertIn('mode_0',response.get_data(as_text=True))
        args.update(csrf_token='test-token',mode_0='value',value_0='web',mode_1='value',value_1='3',mode_2='value',value_2='Web item')
        self.assertEqual(client.post('/data/change',data=args).status_code,302)
