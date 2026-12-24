-- Execute in the target database as administrator after 00_roles.sql.
-- This script is repeatable and does not create/drop the database.
BEGIN;
CREATE SCHEMA IF NOT EXISTS app_data;
CREATE SCHEMA IF NOT EXISTS app_log;
REVOKE ALL ON SCHEMA app_data, app_log FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA app_data REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA app_log REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE IF NOT EXISTS app_data.customers (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 full_name TEXT NOT NULL CHECK (length(trim(full_name)) BETWEEN 2 AND 200),
 email TEXT NOT NULL UNIQUE, phone TEXT,
 owner_role TEXT NOT NULL DEFAULT session_user,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE app_data.customers ADD COLUMN IF NOT EXISTS owner_role TEXT NOT NULL DEFAULT session_user;
ALTER TABLE app_data.customers ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_data.customers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS customers_owner_policy ON app_data.customers;
CREATE POLICY customers_owner_policy ON app_data.customers
 USING (owner_role = session_user) WITH CHECK (owner_role = session_user);
CREATE TABLE IF NOT EXISTS app_data.reservations (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 customer_id BIGINT NOT NULL REFERENCES app_data.customers(id),
 slot TSRANGE NOT NULL,
 EXCLUDE USING gist (slot WITH &&)
);
-- Reservations are a constraint test fixture but still obey ownership on reads/writes.
ALTER TABLE app_data.reservations ADD COLUMN IF NOT EXISTS owner_role TEXT NOT NULL DEFAULT session_user;
CREATE UNIQUE INDEX IF NOT EXISTS customers_id_owner_key ON app_data.customers(id,owner_role);
DO $$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='app_data.reservations'::regclass AND conname='reservation_customer_owner_fk') THEN
  UPDATE app_data.reservations r SET owner_role=c.owner_role
   FROM app_data.customers c WHERE r.customer_id=c.id AND r.owner_role<>c.owner_role;
  ALTER TABLE app_data.reservations ADD CONSTRAINT reservation_customer_owner_fk
   FOREIGN KEY(customer_id,owner_role) REFERENCES app_data.customers(id,owner_role);
 END IF;
END $$;
ALTER TABLE app_data.reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_data.reservations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS reservations_owner_policy ON app_data.reservations;
CREATE POLICY reservations_owner_policy ON app_data.reservations
 USING (owner_role = session_user) WITH CHECK (owner_role = session_user);

CREATE TABLE IF NOT EXISTS app_log.constraint_violation_log (
 event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
 database_name TEXT, db_user TEXT, db_role TEXT, session_id TEXT,
 backend_pid INTEGER, client_address TEXT, application_name TEXT,
 schema_name TEXT, table_name TEXT, operation TEXT, error_type TEXT,
 constraint_name TEXT, sqlstate TEXT NOT NULL, message_text TEXT,
 detail_text TEXT, hint_text TEXT, exception_context TEXT, query_hash TEXT,
 safe_context JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE TABLE IF NOT EXISTS app_log.query_log (
 event_id UUID PRIMARY KEY, occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
 query_hash TEXT NOT NULL, query_name TEXT NOT NULL, operation TEXT NOT NULL,
 duration_ms DOUBLE PRECISION NOT NULL, success BOOLEAN NOT NULL,
 row_count BIGINT, sqlstate TEXT, database_name TEXT, db_user TEXT,
 db_role TEXT, session_id TEXT, backend_pid INTEGER, client_address TEXT,
 application_name TEXT
);
CREATE TABLE IF NOT EXISTS app_log.log_archive (
 event_id UUID PRIMARY KEY, occurred_at TIMESTAMPTZ NOT NULL, kind TEXT NOT NULL, payload JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS app_log.settings (
 singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK(singleton),
 sensitive_fields TEXT[] NOT NULL DEFAULT ARRAY['full_name','email','phone','password','token','secret']
);
INSERT INTO app_log.settings(singleton) VALUES(true) ON CONFLICT DO NOTHING;
CREATE INDEX IF NOT EXISTS idx_log_time ON app_log.constraint_violation_log(occurred_at);
CREATE INDEX IF NOT EXISTS idx_log_sqlstate ON app_log.constraint_violation_log(sqlstate);
CREATE INDEX IF NOT EXISTS idx_log_table ON app_log.constraint_violation_log(table_name);
CREATE INDEX IF NOT EXISTS idx_log_user ON app_log.constraint_violation_log(db_user);
CREATE INDEX IF NOT EXISTS idx_log_app ON app_log.constraint_violation_log(application_name);
CREATE INDEX IF NOT EXISTS idx_log_constraint ON app_log.constraint_violation_log(constraint_name);
CREATE INDEX IF NOT EXISTS idx_query_time ON app_log.query_log(occurred_at);

CREATE OR REPLACE FUNCTION app_log.redact_context(p_data JSONB)
RETURNS JSONB LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, app_log AS $$
DECLARE result JSONB; k TEXT; v JSONB; fields TEXT[];
BEGIN
 SELECT sensitive_fields INTO fields FROM app_log.settings WHERE singleton;
 IF jsonb_typeof(p_data) = 'object' THEN
  result := '{}'::jsonb;
  FOR k,v IN SELECT * FROM jsonb_each(p_data) LOOP
   result := result || jsonb_build_object(k, CASE WHEN lower(k) = ANY(fields)
    THEN to_jsonb('[REDACTED]'::text) ELSE app_log.redact_context(v) END);
  END LOOP;
 ELSIF jsonb_typeof(p_data) = 'array' THEN
  SELECT coalesce(jsonb_agg(app_log.redact_context(value)), '[]'::jsonb) INTO result FROM jsonb_array_elements(p_data);
 ELSE result := p_data;
 END IF;
 RETURN result;
END $$;

CREATE OR REPLACE FUNCTION app_log.get_error_type(p_state TEXT, p_constraint TEXT)
RETURNS TEXT LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE p_state WHEN '23514' THEN 'CHECK' WHEN '23502' THEN 'NOT NULL'
 WHEN '23505' THEN 'UNIQUE' WHEN '23503' THEN 'FOREIGN KEY' WHEN '23P01' THEN 'EXCLUDE'
 WHEN 'P1001' THEN 'TRIGGER' WHEN '42501' THEN
 CASE WHEN p_constraint = 'customers_owner_policy' THEN 'RLS' ELSE 'ACCESS' END
 ELSE CASE WHEN p_state LIKE 'P%' THEN 'PL/pgSQL' ELSE 'UNKNOWN' END END
$$;

-- Raw diagnostic strings may contain entire rows, SQL literals and credentials.
-- Keep standardized messages and structural stack frames only.
CREATE OR REPLACE FUNCTION app_log.capture_error(
 p_state TEXT, p_message TEXT, p_detail TEXT, p_hint TEXT, p_constraint TEXT,
 p_table TEXT, p_context TEXT, p_operation TEXT, p_role TEXT
) RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, app_log AS $$
DECLARE e JSONB; kind TEXT; eid UUID; frames TEXT;
BEGIN
 eid := coalesce(nullif(current_setting('app.event_id',true),'')::uuid, gen_random_uuid());
 IF p_state = '42501' AND p_message LIKE '%row-level security%' THEN p_constraint := 'customers_owner_policy'; END IF;
 kind := app_log.get_error_type(p_state,p_constraint);
 SELECT string_agg(m[1], E'\n') INTO frames
 FROM regexp_matches(p_context, '(PL/pgSQL function [a-zA-Z_][a-zA-Z_0-9.]*\([^\n]*?\) line [0-9]+)', 'g') m;
 e := jsonb_build_object(
 'event_id',eid, 'occurred_at',clock_timestamp(), 'database_name',current_database(),
 'db_user',session_user, 'db_role',p_role,
 'session_id',nullif(current_setting('app.session_id',true),''),
 'backend_pid',pg_backend_pid(), 'client_address',inet_client_addr()::text,
 'application_name',current_setting('application_name',true),
 'schema_name','app_data', 'table_name',coalesce(nullif(p_table,''),'customers'),
 'operation',p_operation, 'error_type',kind, 'constraint_name',nullif(p_constraint,''),
 'sqlstate',p_state, 'message_text',kind || ' operation rejected',
 'detail_text',CASE WHEN coalesce(p_detail,'') <> '' THEN '[REDACTED]' END,
 'hint_text',CASE WHEN coalesce(p_hint,'') <> '' THEN '[REDACTED]' END,
 'exception_context',left(frames,2000), 'query_hash',nullif(current_setting('app.query_hash',true),''),
 'safe_context', app_log.redact_context(jsonb_build_object('values_saved',false,'source','PLpgSQL')));
 -- Independent of transaction rollback; exactly one event per failed action.
 RAISE LOG 'CONSTRAINT_EVENT %', e::text;
 RETURN e;
END $$;

CREATE OR REPLACE FUNCTION app_data.check_customer_email()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE v_state TEXT; v_message TEXT; v_detail TEXT; v_hint TEXT;
 v_constraint TEXT; v_table TEXT; v_context TEXT; e JSONB;
BEGIN
 IF lower(split_part(NEW.email,'@',2)) = 'example.invalid' THEN
  RAISE EXCEPTION USING ERRCODE='P1001', MESSAGE='Email domain is not allowed',
   CONSTRAINT='customer_email_domain', TABLE='customers';
 END IF;
 RETURN NEW;
EXCEPTION WHEN OTHERS THEN
 GET STACKED DIAGNOSTICS v_state=RETURNED_SQLSTATE,v_message=MESSAGE_TEXT,
  v_detail=PG_EXCEPTION_DETAIL,v_hint=PG_EXCEPTION_HINT,v_constraint=CONSTRAINT_NAME,
  v_table=TABLE_NAME,v_context=PG_EXCEPTION_CONTEXT;
 e := app_log.capture_error(v_state,v_message,v_detail,v_hint,v_constraint,v_table,v_context,TG_OP,current_user);
 RAISE EXCEPTION USING ERRCODE=v_state,MESSAGE=e->>'message_text',DETAIL=e::text,
  TABLE=coalesce(e->>'table_name',''),CONSTRAINT=coalesce(e->>'constraint_name','');
END $$;
DROP TRIGGER IF EXISTS trg_check_customer_email ON app_data.customers;
CREATE TRIGGER trg_check_customer_email BEFORE INSERT OR UPDATE OF email ON app_data.customers
 FOR EACH ROW EXECUTE FUNCTION app_data.check_customer_email();

-- Only named operations and typed parameters; never arbitrary dynamic SQL.
-- Owner is a NOLOGIN, non-table-owner role WITHOUT BYPASSRLS.
CREATE OR REPLACE FUNCTION app_data.execute_action(p_action TEXT, p_data JSONB)
RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, app_data, app_log AS $$
DECLARE v_id BIGINT; v_state TEXT; v_message TEXT; v_detail TEXT; v_hint TEXT;
 v_constraint TEXT; v_table TEXT; v_context TEXT; e JSONB;
BEGIN
 CASE p_action
 WHEN 'INSERT' THEN
  INSERT INTO app_data.customers(full_name,email,phone,owner_role)
  VALUES(p_data->>'full_name',p_data->>'email',p_data->>'phone',coalesce(p_data->>'owner_role',session_user))
  RETURNING id INTO v_id;
 WHEN 'UPDATE' THEN
  UPDATE app_data.customers SET full_name=p_data->>'full_name',email=p_data->>'email',phone=p_data->>'phone'
  WHERE id=(p_data->>'id')::bigint RETURNING id INTO v_id;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='Customer not found'; END IF;
 WHEN 'DELETE' THEN
  DELETE FROM app_data.customers WHERE id=(p_data->>'id')::bigint RETURNING id INTO v_id;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='Customer not found'; END IF;
 WHEN 'RESERVE' THEN
  -- Verify visibility separately, while preserving the FK failure for missing IDs.
  INSERT INTO app_data.reservations(customer_id,slot)
   VALUES((p_data->>'customer_id')::bigint,(p_data->>'slot')::tsrange) RETURNING id INTO v_id;
 WHEN 'BATCH' THEN
  INSERT INTO app_data.customers(full_name,email) VALUES(p_data->>'full_name',p_data->>'email');
  INSERT INTO app_data.customers(full_name,email) VALUES(p_data->>'second_name',p_data->>'second_email') RETURNING id INTO v_id;
 ELSE RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='Unknown operation';
 END CASE;
 RETURN v_id;
EXCEPTION WHEN OTHERS THEN
 GET STACKED DIAGNOSTICS v_state=RETURNED_SQLSTATE, v_message=MESSAGE_TEXT,
  v_detail=PG_EXCEPTION_DETAIL, v_hint=PG_EXCEPTION_HINT, v_constraint=CONSTRAINT_NAME,
  v_table=TABLE_NAME, v_context=PG_EXCEPTION_CONTEXT;
 IF v_state='P1001' AND v_constraint='customer_email_domain' THEN
  -- The known trigger already emitted a sanitized event. Do not emit it twice.
  e := v_detail::jsonb;
 ELSE
  e := app_log.capture_error(v_state,v_message,v_detail,v_hint,v_constraint,v_table,v_context,
   CASE WHEN p_action IN ('INSERT','UPDATE','DELETE','RESERVE','BATCH') THEN p_action ELSE 'UNKNOWN' END,current_user);
 END IF;
 -- Preserve SQLSTATE and identifiers, replace unsafe free text before server/client logging.
 RAISE EXCEPTION USING ERRCODE=v_state, MESSAGE=e->>'message_text', DETAIL=e::text,
  TABLE=coalesce(e->>'table_name',''), CONSTRAINT=coalesce(e->>'constraint_name','');
END $$;
ALTER FUNCTION app_data.execute_action(TEXT,JSONB) OWNER TO coursework_executor;
CREATE OR REPLACE FUNCTION app_data.add_customer(p_name TEXT,p_email TEXT,p_phone TEXT)
RETURNS BIGINT LANGUAGE sql SET search_path = pg_catalog AS $$
 SELECT app_data.execute_action('INSERT',jsonb_build_object('full_name',p_name,'email',p_email,'phone',p_phone))
$$;
CREATE OR REPLACE FUNCTION app_data.update_customer(p_id BIGINT,p_name TEXT,p_email TEXT,p_phone TEXT)
RETURNS BOOLEAN LANGUAGE sql SET search_path = pg_catalog AS $$
 SELECT app_data.execute_action('UPDATE',jsonb_build_object('id',p_id,'full_name',p_name,'email',p_email,'phone',p_phone)) IS NOT NULL
$$;
CREATE OR REPLACE PROCEDURE app_data.add_customer_pair(p_name TEXT,p_email TEXT,p_second_name TEXT,p_second_email TEXT)
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
 PERFORM app_data.execute_action('BATCH',jsonb_build_object('full_name',p_name,'email',p_email,'second_name',p_second_name,'second_email',p_second_email));
END $$;

-- Separate logger connection commits this after the application transaction is rolled back.
CREATE OR REPLACE FUNCTION app_log.persist_event(p_event JSONB)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, app_log AS $$
 INSERT INTO app_log.constraint_violation_log SELECT r.*
 FROM jsonb_populate_record(NULL::app_log.constraint_violation_log,p_event) r
 ON CONFLICT(event_id) DO NOTHING
$$;
CREATE OR REPLACE FUNCTION app_log.persist_query(p_event JSONB)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, app_log AS $$
 INSERT INTO app_log.query_log SELECT r.* FROM jsonb_populate_record(NULL::app_log.query_log,p_event) r
 ON CONFLICT(event_id) DO NOTHING
$$;

CREATE OR REPLACE VIEW app_log.errors_by_type AS
 SELECT sqlstate,error_type,count(*) AS error_count FROM app_log.constraint_violation_log GROUP BY sqlstate,error_type;
CREATE OR REPLACE VIEW app_log.errors_by_user AS
 SELECT db_user,count(*) AS error_count FROM app_log.constraint_violation_log GROUP BY db_user;
CREATE OR REPLACE VIEW app_log.errors_by_application AS
 SELECT application_name,count(*) AS error_count FROM app_log.constraint_violation_log GROUP BY application_name;
CREATE OR REPLACE VIEW app_log.errors_by_table AS
 SELECT table_name,operation,count(*) AS error_count FROM app_log.constraint_violation_log GROUP BY table_name,operation;
CREATE OR REPLACE VIEW app_log.errors_by_day AS
 SELECT date_trunc('day',occurred_at) AS day,count(*) AS error_count FROM app_log.constraint_violation_log GROUP BY 1;
CREATE OR REPLACE VIEW app_log.errors_by_constraint AS
 SELECT constraint_name,sqlstate,count(*) AS error_count,
  round(100.0*count(*)/nullif(sum(count(*)) OVER (),0),2) AS percent
 FROM app_log.constraint_violation_log GROUP BY constraint_name,sqlstate;
CREATE OR REPLACE VIEW app_log.repeated_errors AS
 SELECT query_hash,sqlstate,constraint_name,count(*) AS error_count,
  min(occurred_at) AS first_seen,max(occurred_at) AS last_seen
 FROM app_log.constraint_violation_log GROUP BY query_hash,sqlstate,constraint_name HAVING count(*)>1;
CREATE OR REPLACE FUNCTION app_log.error_timeline(p_from TIMESTAMPTZ,p_to TIMESTAMPTZ,p_unit TEXT DEFAULT 'hour')
RETURNS TABLE(bucket TIMESTAMPTZ,error_count BIGINT,unique_users BIGINT) LANGUAGE plpgsql STABLE AS $$
BEGIN
 IF p_unit NOT IN ('minute','hour','day') OR p_from >= p_to OR p_to-p_from > interval '31 days' THEN
  RAISE EXCEPTION 'Invalid interval (maximum 31 days)';
 END IF;
 RETURN QUERY
 SELECT s, count(l.event_id),count(DISTINCT l.db_user)
 FROM generate_series(date_trunc(p_unit,p_from),date_trunc(p_unit,p_to),('1 '||p_unit)::interval) s
 LEFT JOIN app_log.constraint_violation_log l ON date_trunc(p_unit,l.occurred_at)=s AND l.occurred_at>=p_from AND l.occurred_at<p_to
 WHERE s<p_to GROUP BY s ORDER BY s;
END $$;
CREATE OR REPLACE FUNCTION app_log.archive_before(p_before TIMESTAMPTZ)
RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, app_log AS $$
DECLARE n BIGINT; m BIGINT;
BEGIN
 IF p_before > now()-interval '1 day' THEN RAISE EXCEPTION 'Keep at least one day of active events'; END IF;
 WITH moved AS (DELETE FROM app_log.constraint_violation_log WHERE occurred_at<p_before RETURNING *)
 INSERT INTO app_log.log_archive SELECT event_id,occurred_at,'error',to_jsonb(moved) FROM moved;
 GET DIAGNOSTICS n=ROW_COUNT;
 WITH moved AS (DELETE FROM app_log.query_log WHERE occurred_at<p_before RETURNING *)
 INSERT INTO app_log.log_archive SELECT event_id,occurred_at,'query',to_jsonb(moved) FROM moved;
 GET DIAGNOSTICS m=ROW_COUNT;
 RETURN n+m;
END $$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app_data,app_log FROM PUBLIC;
REVOKE ALL ON PROCEDURE app_data.add_customer_pair(TEXT,TEXT,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA app_log FROM coursework_logger;
GRANT USAGE ON SCHEMA app_data,app_log TO coursework_app,coursework_executor;
GRANT SELECT ON app_data.customers TO coursework_app;
GRANT SELECT,INSERT,UPDATE,DELETE ON app_data.customers,app_data.reservations TO coursework_executor;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA app_data TO coursework_executor;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA app_data TO coursework_app,coursework_executor;
GRANT EXECUTE ON PROCEDURE app_data.add_customer_pair(TEXT,TEXT,TEXT,TEXT) TO coursework_app;
GRANT EXECUTE ON FUNCTION app_log.capture_error(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT) TO coursework_executor;
GRANT SELECT ON ALL TABLES IN SCHEMA app_log TO coursework_app;
REVOKE SELECT ON app_log.settings,app_log.log_archive FROM coursework_app;
GRANT EXECUTE ON FUNCTION app_log.error_timeline(TIMESTAMPTZ,TIMESTAMPTZ,TEXT) TO coursework_app;
GRANT USAGE ON SCHEMA app_log TO coursework_logger;
GRANT EXECUTE ON FUNCTION app_log.persist_event(JSONB),app_log.persist_query(JSONB) TO coursework_logger;
COMMIT;
