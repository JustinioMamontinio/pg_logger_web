-- Выполнять от имени администратора PostgreSQL.
CREATE DATABASE coursework_db;

-- После подключения к coursework_db выполнить оставшуюся часть файла.
-- Создание ролей (если они ещё не существуют):
DO $$ BEGIN
    CREATE ROLE coursework_app LOGIN PASSWORD 'change-this-db-password';
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
    CREATE ROLE coursework_logger LOGIN PASSWORD 'change-this-log-password';
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE SCHEMA IF NOT EXISTS app_data;
CREATE SCHEMA IF NOT EXISTS app_log;

CREATE TABLE IF NOT EXISTS app_data.customers (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    full_name TEXT NOT NULL CHECK (length(trim(full_name)) >= 2),
    email TEXT NOT NULL UNIQUE,
    phone TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS app_log.constraint_violation_log (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    database_name TEXT,
    db_user TEXT,
    db_role TEXT,
    session_id TEXT,
    backend_pid INTEGER,
    client_address TEXT,
    application_name TEXT,
    schema_name TEXT,
    table_name TEXT,
    operation TEXT,
    error_type TEXT,
    constraint_name TEXT,
    sqlstate TEXT NOT NULL,
    message_text TEXT,
    detail_text TEXT,
    hint_text TEXT,
    exception_context TEXT,
    query_hash TEXT,
    safe_context JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_log_time ON app_log.constraint_violation_log(occurred_at);
CREATE INDEX IF NOT EXISTS idx_log_sqlstate ON app_log.constraint_violation_log(sqlstate);
CREATE INDEX IF NOT EXISTS idx_log_table ON app_log.constraint_violation_log(table_name);
CREATE INDEX IF NOT EXISTS idx_log_user ON app_log.constraint_violation_log(db_user);
CREATE INDEX IF NOT EXISTS idx_log_app ON app_log.constraint_violation_log(application_name);
CREATE INDEX IF NOT EXISTS idx_log_constraint ON app_log.constraint_violation_log(constraint_name);

-- Функция классифицирует тип ошибки по SQLSTATE.
CREATE OR REPLACE FUNCTION app_log.get_error_type(p_state TEXT, p_constraint TEXT)
RETURNS TEXT LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    CASE p_state
        WHEN '23514' THEN RETURN 'CHECK';
        WHEN '23502' THEN RETURN 'NOT NULL';
        WHEN '23505' THEN RETURN 'UNIQUE';
        WHEN '23503' THEN RETURN 'FOREIGN KEY';
        WHEN '23P01' THEN RETURN 'EXCLUDE';
        WHEN '42501' THEN RETURN 'RLS / ACCESS';
        ELSE
            IF p_state LIKE 'P%' THEN RETURN 'PL/pgSQL'; END IF;
            RETURN 'UNKNOWN';
    END CASE;
END;
$$;

-- Служебная функция для регистрации ошибки внутри PL/pgSQL.
-- Запись в таблицу здесь транзакционная; RAISE LOG служит отдельным каналом.
CREATE OR REPLACE FUNCTION app_log.write_error(
    p_state TEXT, p_message TEXT, p_detail TEXT, p_hint TEXT,
    p_constraint TEXT, p_table TEXT, p_context TEXT,
    p_operation TEXT DEFAULT 'UNKNOWN'
) RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, app_log AS $$
DECLARE
    v_id UUID := gen_random_uuid();
BEGIN
    INSERT INTO app_log.constraint_violation_log(
        event_id, database_name, db_user, db_role, session_id, backend_pid,
        client_address, application_name, schema_name, table_name, operation,
        error_type, constraint_name, sqlstate, message_text, detail_text,
        hint_text, exception_context, query_hash, safe_context
    ) VALUES (
        v_id, current_database(), session_user, current_user,
        current_setting('application_name', true), pg_backend_pid(),
        inet_client_addr()::text, current_setting('application_name', true),
        'app_data', p_table, p_operation,
        app_log.get_error_type(p_state, p_constraint), p_constraint, p_state,
        left(p_message, 1000), left(p_detail, 1000), left(p_hint, 1000),
        left(p_context, 2000), NULL,
        jsonb_build_object('values_saved', false, 'source', 'PLpgSQL')
    );
    RAISE LOG 'CONSTRAINT_EVENT id=% sqlstate=% table=% operation=% constraint=%',
        v_id, p_state, p_table, p_operation, p_constraint;
    RETURN v_id;
END;
$$;

-- DML-обёртка добавления. Значения клиента не попадают в журнал.
CREATE OR REPLACE FUNCTION app_data.add_customer(
    p_name TEXT, p_email TEXT, p_phone TEXT
) RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, app_data, app_log AS $$
DECLARE
    v_id BIGINT;
    v_state TEXT; v_message TEXT; v_detail TEXT; v_hint TEXT;
    v_constraint TEXT; v_table TEXT; v_context TEXT;
BEGIN
    INSERT INTO app_data.customers(full_name, email, phone)
    VALUES (p_name, p_email, p_phone) RETURNING id INTO v_id;
    RETURN v_id;
EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS
        v_state = RETURNED_SQLSTATE,
        v_message = MESSAGE_TEXT,
        v_detail = PG_EXCEPTION_DETAIL,
        v_hint = PG_EXCEPTION_HINT,
        v_constraint = CONSTRAINT_NAME,
        v_table = TABLE_NAME,
        v_context = PG_EXCEPTION_CONTEXT;
    PERFORM app_log.write_error(v_state, v_message, v_detail, v_hint,
        v_constraint, COALESCE(v_table, 'customers'), v_context, 'INSERT');
    RAISE;
END;
$$;

-- DML-обёртка изменения.
CREATE OR REPLACE FUNCTION app_data.update_customer(
    p_id BIGINT, p_name TEXT, p_email TEXT, p_phone TEXT
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, app_data, app_log AS $$
DECLARE
    v_state TEXT; v_message TEXT; v_detail TEXT; v_hint TEXT;
    v_constraint TEXT; v_table TEXT; v_context TEXT;
BEGIN
    UPDATE app_data.customers
    SET full_name = p_name, email = p_email, phone = p_phone
    WHERE id = p_id;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'Customer not found'; END IF;
    RETURN TRUE;
EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS
        v_state = RETURNED_SQLSTATE,
        v_message = MESSAGE_TEXT,
        v_detail = PG_EXCEPTION_DETAIL,
        v_hint = PG_EXCEPTION_HINT,
        v_constraint = CONSTRAINT_NAME,
        v_table = TABLE_NAME,
        v_context = PG_EXCEPTION_CONTEXT;
    PERFORM app_log.write_error(v_state, v_message, v_detail, v_hint,
        v_constraint, COALESCE(v_table, 'customers'), v_context, 'UPDATE');
    RAISE;
END;
$$;

-- Пример триггерной бизнес-проверки. Адреса из домена example.invalid
-- запрещены; значения полей в журнал не передаются.
CREATE OR REPLACE FUNCTION app_data.check_customer_email()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    v_state TEXT; v_message TEXT; v_detail TEXT; v_hint TEXT;
    v_constraint TEXT; v_table TEXT; v_context TEXT;
BEGIN
    IF lower(split_part(NEW.email, '@', 2)) = 'example.invalid' THEN
        RAISE EXCEPTION USING ERRCODE = 'P1001',
            MESSAGE = 'Email domain is not allowed';
    END IF;
    RETURN NEW;
EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS
        v_state = RETURNED_SQLSTATE, v_message = MESSAGE_TEXT,
        v_detail = PG_EXCEPTION_DETAIL, v_hint = PG_EXCEPTION_HINT,
        v_constraint = CONSTRAINT_NAME, v_table = TABLE_NAME,
        v_context = PG_EXCEPTION_CONTEXT;
    PERFORM app_log.write_error(v_state, v_message, v_detail, v_hint,
        v_constraint, COALESCE(v_table, 'customers'), v_context, TG_OP);
    RAISE;
END;
$$;

DROP TRIGGER IF EXISTS trg_check_customer_email ON app_data.customers;
CREATE TRIGGER trg_check_customer_email
BEFORE INSERT OR UPDATE OF email ON app_data.customers
FOR EACH ROW EXECUTE FUNCTION app_data.check_customer_email();

-- Аналитические представления.
CREATE OR REPLACE VIEW app_log.errors_by_type AS
SELECT sqlstate, error_type, count(*) AS error_count
FROM app_log.constraint_violation_log GROUP BY sqlstate, error_type;

CREATE OR REPLACE VIEW app_log.errors_by_user AS
SELECT db_user, count(*) AS error_count
FROM app_log.constraint_violation_log GROUP BY db_user;

CREATE OR REPLACE VIEW app_log.errors_by_application AS
SELECT application_name, count(*) AS error_count
FROM app_log.constraint_violation_log GROUP BY application_name;

CREATE OR REPLACE VIEW app_log.errors_by_table AS
SELECT table_name, operation, count(*) AS error_count
FROM app_log.constraint_violation_log GROUP BY table_name, operation;

CREATE OR REPLACE VIEW app_log.errors_by_day AS
SELECT date_trunc('day', occurred_at) AS day, count(*) AS error_count
FROM app_log.constraint_violation_log GROUP BY date_trunc('day', occurred_at);

-- Приложение может читать и менять только данные клиентов.
GRANT USAGE ON SCHEMA app_data TO coursework_app;
GRANT SELECT ON app_data.customers TO coursework_app;
GRANT EXECUTE ON FUNCTION app_data.add_customer(TEXT,TEXT,TEXT) TO coursework_app;
GRANT EXECUTE ON FUNCTION app_data.update_customer(BIGINT,TEXT,TEXT,TEXT) TO coursework_app;
GRANT USAGE ON SCHEMA app_log TO coursework_app;
GRANT SELECT ON app_log.constraint_violation_log, app_log.errors_by_type,
    app_log.errors_by_user, app_log.errors_by_application,
    app_log.errors_by_table, app_log.errors_by_day TO coursework_app;

-- Отдельная роль Python-процесса для записи после отката.
GRANT USAGE ON SCHEMA app_log TO coursework_logger;
GRANT INSERT ON app_log.constraint_violation_log TO coursework_logger;
