import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import psycopg
from psycopg import sql

import app
import connections
import db
import explorer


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
                CREATE TABLE public."odd%;table" (
                    id integer GENERATED ALWAYS AS IDENTITY,
                    "quoted% column" text,
                    PRIMARY KEY(id) INCLUDE ("quoted% column")
                );
                GRANT USAGE ON SCHEMA public TO coursework_app;
                GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO coursework_app;
                GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO coursework_app;''')
        cls.path=Path(__file__).resolve().parents[1]/'artifacts/test-connections.json'
        cfg=db.db_config()
        cls.path.write_text(json.dumps({'external':{k:v for k,v in {**cfg,'dbname':cls.database}.items() if k in ('host','port','dbname','user','password')}}))
        cls.env=patch.dict(os.environ,{'DB_PROFILES_FILE':str(cls.path)})
        cls.env.start()
        profiles = explorer.profiles()
        cls.external = explorer.config(profiles['external'])
        cls.default = explorer.config(profiles['default'])


    @classmethod
    def tearDownClass(cls):
        cls.env.stop()
        cls.path.unlink(missing_ok=True)
        with psycopg.connect(**cls.admin,autocommit=True) as conn:
            conn.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(cls.database)))

    def info(self,table='inventory'):
        return explorer.metadata(self.external,'public',table)

    def test_crud_types_defaults_composite_key(self):
        info=self.info()
        self.assertEqual(info['keys'],['site','code'])
        explorer.mutate(self.external,info,'INSERT',{'site':'north','code':'1','title':'Product','payload':'{"x":1}','labels':'{a,b}','day':'2026-12-24'})
        row=explorer.rows(self.external,info)[0]
        self.assertEqual(row['amount'],'0.00')
        self.assertEqual(row['calculated'],'Product!')
        explorer.mutate(self.external,info,'UPDATE',{'title':'Updated','payload':None},{'site':'north','code':'1'},row[info['version_alias']])
        with self.assertRaises(psycopg.errors.SerializationFailure):
            explorer.mutate(self.external,info,'UPDATE',{'title':'Stale'},{'site':'north','code':'1'},row[info['version_alias']])
        row=explorer.rows(self.external,info)[0]
        self.assertIsNone(row['payload'])
        explorer.mutate(self.external,info,'DELETE',{}, {'site':'north','code':'1'},row[info['version_alias']])

    def test_errors_audited_outside_target(self):
        sid='external-'+uuid4().hex
        with self.assertRaises(psycopg.errors.CheckViolation):
            explorer.mutate(self.external,self.info(),'INSERT',{'site':'bad','code':'2','title':'PRIVATE_VALUE','amount':'-1'},sid=sid)
        with psycopg.connect(**self.admin) as conn:
            row=conn.execute('SELECT database_name,sqlstate,detail_text FROM app_log.constraint_violation_log WHERE session_id=%s',(sid,)).fetchone()
        self.assertEqual(row[0],self.database)
        self.assertEqual(row[1],'23514')
        self.assertNotIn('PRIVATE_VALUE',str(row))
        with psycopg.connect(**self.target) as conn:
            self.assertIsNone(conn.execute("SELECT to_regnamespace('app_log')").fetchone()[0])

    def test_quoted_identifiers_and_generated_protection(self):
        info=self.info('odd%;table')
        self.assertEqual(info['keys'], ['id'])
        explorer.mutate(self.external,info,'INSERT',{'quoted% column':"'); DROP TABLE inventory; --"})
        self.assertEqual(len(explorer.rows(self.external,info)),1)
        with self.assertRaises(ValueError):
            explorer.mutate(self.external,info,'INSERT',{'id':'99'})
        with self.assertRaises(LookupError):
            self.info('inventory; DROP TABLE inventory')

    def test_no_primary_key_exact_row_crud(self):
        info=self.info('no_key')
        explorer.mutate(self.external,info,'INSERT',{'note':'visible'})
        explorer.mutate(self.external,info,'INSERT',{'note':'visible'})
        self.assertTrue(info['editable'])
        self.assertTrue(info['physical_key'])
        row=explorer.rows(self.external,info)[0]
        key={k:row[k] for k in info['keys']}
        explorer.mutate(self.external,info,'UPDATE',{'note':'changed'},key,row[info['version_alias']])
        with self.assertRaises(psycopg.errors.SerializationFailure):
            explorer.mutate(self.external,info,'DELETE',{},key,row[info['version_alias']])
        records=explorer.rows(self.external,info)
        self.assertEqual(sorted(r['note'] for r in records),['changed','visible'])
        row=next(r for r in records if r['note']=='changed')
        explorer.mutate(self.external,info,'DELETE',{}, {k:row[k] for k in info['keys']},row[info['version_alias']])
        self.assertEqual(len(explorer.rows(self.external,info)),1)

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

    def test_web_connection_saved_and_audited(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ,{'CONNECTION_STORE':str(Path(folder)/'profiles.sqlite3')}):
            client=app.app.test_client()
            with client.session_transaction() as s:
                s.update(logged_in=True,session_id='connection-test',csrf='token')
            config=db.db_config()
            data={k:str(config[k]) for k in ('host','port','user','password')}
            data.update(label='Склад и заказы',dbname=self.database,sslmode='prefer',csrf_token='token')
            result=client.post('/connections/add',data=data)
            self.assertEqual(result.status_code,302)
            saved=connections.all_profiles()
            self.assertEqual(len(saved),1)
            profile=next(iter(saved))
            # Проверяем, что профиль читается из хранилища через новое соединение.
            self.assertEqual(explorer.profiles()[profile]['dbname'],self.database)
            html=client.get(result.location).get_data(as_text=True)
            self.assertIn('Склад и заказы',html)
            self.assertIn('Основная база',html)
            self.assertNotIn('РћС',html)
            self.assertNotIn(config['password'],html)
            self.assertNotIn(config['password'],str(dict(result.headers)))
            data['password']='wrong-private-password'
            failure=client.post('/connections/add',data=data)
            self.assertEqual(failure.status_code,200)
            self.assertNotIn(data['password'],failure.get_data(as_text=True))
            self.assertEqual(len(connections.all_profiles()),1)
            with psycopg.connect(**self.admin) as conn:
                source=conn.execute("SELECT database_name FROM app_log.constraint_violation_log WHERE session_id='connection-test' ORDER BY occurred_at DESC LIMIT 1").fetchone()
            self.assertEqual(source[0],self.database)
            self.assertEqual(client.post('/connections/add',data={}).status_code,400)

    def test_all_stand_tables_offer_crud(self):
        client=app.app.test_client()
        with client.session_transaction() as s:
            s.update(logged_in=True,session_id='stand-permissions',csrf='token')
        for schema,table in [('app_data','customers'),('app_data','reservations'),('demo','inventory')]:
            with self.subTest(table=table):
                info=explorer.metadata(self.default,schema,table)
                self.assertTrue(info['can_insert'])
                self.assertTrue(info['can_update'])
                self.assertTrue(info['can_delete'])
                page=client.get('/data',query_string=dict(schema=schema,table=table)).get_data(as_text=True)
                self.assertIn('Добавить запись',page)
                self.assertNotIn('Учебный пример',page)

    def test_generic_crud_on_each_stand_table(self):
        marker='crud-'+uuid4().hex
        customer=explorer.metadata(self.default,'app_data','customers')
        reservation=explorer.metadata(self.default,'app_data','reservations')
        stock=explorer.metadata(self.default,'demo','inventory')
        explorer.mutate(self.default,customer,'INSERT',{'full_name':'CRUD Test','email':marker+'@test.local'})
        with db.connect() as conn:
            c=conn.execute('SELECT id::text,xmin::text AS version FROM app_data.customers WHERE email=%s',(marker+'@test.local',)).fetchone()
        explorer.mutate(self.default,customer,'UPDATE',{'full_name':'CRUD Updated'},{'id':c['id']},c['version'])
        # Разные ID клиентов дают непересекающиеся интервалы при повторных запусках.
        import datetime
        start=datetime.datetime(2300,1,1)+datetime.timedelta(seconds=int(c['id'])*10)
        slot=f'[{start.isoformat()},{(start+datetime.timedelta(seconds=5)).isoformat()})'
        explorer.mutate(self.default,reservation,'INSERT',{'customer_id':c['id'],'slot':slot})
        with db.connect() as conn:
            r=conn.execute('SELECT id::text,xmin::text AS version FROM app_data.reservations WHERE customer_id=%s',(c['id'],)).fetchone()
        explorer.mutate(self.default,reservation,'UPDATE',{'slot':slot},{'id':r['id']},r['version'])
        with db.connect() as conn:
            r=conn.execute('SELECT id::text,xmin::text AS version FROM app_data.reservations WHERE id=%s',(r['id'],)).fetchone()
        explorer.mutate(self.default,reservation,'DELETE',{}, {'id':r['id']},r['version'])
        explorer.mutate(self.default,stock,'INSERT',{'warehouse':'test','sku':marker,'title':'CRUD item'})
        with db.connect() as conn:
            version=conn.execute('SELECT xmin::text AS version FROM demo.inventory WHERE warehouse=%s AND sku=%s',('test',marker)).fetchone()['version']
        explorer.mutate(self.default,stock,'UPDATE',{'quantity':'5'},{'warehouse':'test','sku':marker},version)
        with db.connect() as conn:
            row=conn.execute('SELECT quantity,xmin::text AS version FROM demo.inventory WHERE warehouse=%s AND sku=%s',('test',marker)).fetchone()
        self.assertEqual(row['quantity'],5)
        explorer.mutate(self.default,stock,'DELETE',{}, {'warehouse':'test','sku':marker},row['version'])
        with db.connect() as conn:
            c=conn.execute('SELECT id::text,full_name,xmin::text AS version FROM app_data.customers WHERE id=%s',(c['id'],)).fetchone()
        self.assertEqual(c['full_name'],'CRUD Updated')
        explorer.mutate(self.default,customer,'DELETE',{}, {'id':c['id']},c['version'])
