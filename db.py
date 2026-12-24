"""Named, parameterized queries with rollback-independent, value-free auditing."""
import hashlib
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
from time import perf_counter
from datetime import datetime, timezone
from uuid import uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg import sql


def parameterized_sql(statement):
    # psycopg's placeholder parser also sees percent signs inside quoted identifiers.
    if isinstance(statement, sql.Identifier):
        return statement.as_string().replace('%', '%%')
    if isinstance(statement, sql.Composed):
        return ''.join(parameterized_sql(part) for part in statement)
    return statement if isinstance(statement, str) else statement.as_string()

QUERIES = {
    'customers': ('SELECT', 'SELECT id,full_name,email,phone,created_at FROM app_data.customers ORDER BY id LIMIT 500'),
    'customer': ('SELECT', 'SELECT id,full_name,email,phone FROM app_data.customers WHERE id=%s'),
    'add_customer': ('INSERT', 'SELECT app_data.add_customer(%s,%s,%s) AS id'),
    'update_customer': ('UPDATE', 'SELECT app_data.update_customer(%s,%s,%s,%s) AS updated'),
    'action': ('ACTION', 'SELECT app_data.execute_action(%s,%s) AS id'),
    'pair': ('BATCH', 'CALL app_data.add_customer_pair(%s,%s,%s,%s)'),
    'health': ('SELECT', 'SELECT current_database() AS database, current_user AS db_user, version() AS version'),
    'events': ('SELECT', '''SELECT * FROM app_log.constraint_violation_log
        WHERE (%s::timestamptz IS NULL OR occurred_at >= %s::timestamptz)
        AND (%s::timestamptz IS NULL OR occurred_at < %s::timestamptz)
        AND (%s::text IS NULL OR sqlstate=%s)
        AND (%s::text IS NULL OR table_name=%s)
        AND (%s::text IS NULL OR constraint_name=%s)
        AND (%s::text IS NULL OR db_user=%s)
        AND (%s::text IS NULL OR application_name=%s)
        ORDER BY occurred_at DESC LIMIT 200'''),
    'by_type': ('SELECT', 'SELECT * FROM app_log.errors_by_type ORDER BY error_count DESC'),
    'by_user': ('SELECT', 'SELECT * FROM app_log.errors_by_user ORDER BY error_count DESC'),
    'by_application': ('SELECT', 'SELECT * FROM app_log.errors_by_application ORDER BY error_count DESC'),
    'by_table': ('SELECT', 'SELECT * FROM app_log.errors_by_table ORDER BY error_count DESC'),
    'by_constraint': ('SELECT', 'SELECT * FROM app_log.errors_by_constraint ORDER BY error_count DESC'),
    'repeated': ('SELECT', 'SELECT * FROM app_log.repeated_errors ORDER BY error_count DESC LIMIT 100'),
    'timeline': ('SELECT', 'SELECT * FROM app_log.error_timeline(%s,%s,%s)'),
    'queries': ('SELECT', 'SELECT * FROM app_log.query_log ORDER BY occurred_at DESC LIMIT 200'),
}

QUERIES['events_database'] = ('SELECT', QUERIES['events'][1].replace('ORDER BY occurred_at', 'AND (%s::text IS NULL OR database_name=%s) ORDER BY occurred_at'))



def db_config(logger=False):
    # Logger shares endpoint/database unless explicitly overridden, never its identity.
    def setting(key, default):
        return os.getenv('DB_LOG_' + key, os.getenv('DB_' + key, default)) if logger else os.getenv('DB_' + key, default)
    return dict(host=setting('HOST', 'localhost'), port=setting('PORT', '5432'),
                dbname=setting('NAME', 'coursework_db'),
                user=os.getenv('DB_LOG_USER', 'coursework_logger') if logger else os.getenv('DB_USER', 'coursework_app'),
                password=os.getenv('DB_LOG_PASSWORD', '') if logger else os.getenv('DB_PASSWORD', ''),
                application_name='coursework_logger' if logger else 'coursework_web_service',
                connect_timeout=3, options='-c statement_timeout=5000 -c lock_timeout=2000')


def connect(logger=False):
    return psycopg.connect(**db_config(logger), row_factory=dict_row)


def audit_logger():
    logger = logging.getLogger('coursework.sql')
    if not logger.handlers:
        path = Path(os.getenv('SQL_LOG_PATH', str(Path(__file__).parent / 'logs/sql.jsonl')))
        path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(path, maxBytes=5_000_000, backupCount=5, encoding='utf-8')
        handler.setFormatter(logging.Formatter('%(message)s'))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def persist(query, error=None):
    """Never mask the original result/error with an audit channel failure."""
    try:
        audit_logger().info(json.dumps({'query': query, 'error': error}, ensure_ascii=False, default=str))
    except Exception:
        logging.getLogger(__name__).error('Local SQL audit unavailable; event_id=%s', query['event_id'])
    try:
        with connect(logger=True) as conn:
            if error:
                conn.execute('SELECT app_log.persist_event(%s)', (Jsonb(error),))
            conn.execute('SELECT app_log.persist_query(%s)', (Jsonb(query),))
    except psycopg.Error as exc:
        # No traceback: PostgreSQL exception details can contain private input.
        logging.getLogger(__name__).error('Database audit unavailable; event_id=%s sqlstate=%s', query['event_id'], exc.sqlstate)


def execute(name, params=(), *, session_id=None):
    operation, statement = QUERIES[name]  # Unknown names fail before any connection.
    if name == 'action' and params and params[0] in ('INSERT','UPDATE','DELETE','RESERVE','BATCH'):
        operation = params[0]
    return execute_statement(name, operation, statement, params, session_id=session_id)


def execute_statement(name, operation, statement, params=(), *, session_id=None, config=None, expect_one=False):
    """Internal API: callers compose identifiers with psycopg.sql, values stay bound."""
    started = perf_counter()
    trusted_diagnostics = config is None
    config = config or db_config()
    template = statement if isinstance(statement, str) else statement.as_string()
    event = dict(event_id=str(uuid4()), occurred_at=datetime.now(timezone.utc).isoformat(),
                 query_hash=hashlib.sha256(template.encode()).hexdigest(), query_name=name,
                 operation=operation, duration_ms=0, success=False, row_count=None, sqlstate=None,
                 database_name=config['dbname'], db_user=config['user'], db_role=config['user'],
                 session_id=session_id or str(uuid4()), backend_pid=None, client_address=None,
                 application_name=config['application_name'])
    error = None
    try:
        with psycopg.connect(**config, row_factory=dict_row) as conn:
            origin = conn.execute('''SELECT current_database() AS database_name, session_user AS db_user,
                current_user AS db_role, pg_backend_pid() AS backend_pid, inet_client_addr()::text AS client_address''').fetchone()
            event.update(origin)
            conn.execute("SELECT set_config('app.event_id',%s,true),set_config('app.session_id',%s,true),set_config('app.query_hash',%s,true)",
                         (event['event_id'], event['session_id'], event['query_hash']))
            cursor = conn.execute(parameterized_sql(statement), params)
            rows = cursor.fetchall() if cursor.description else []
            event['row_count'] = cursor.rowcount
            if expect_one and cursor.rowcount != 1:
                raise psycopg.errors.SerializationFailure('Row changed or is no longer visible')
        event['success'] = True  # Includes successful commit, not just execute().
        return rows
    except psycopg.Error as exc:
        state = exc.sqlstate or '08000'
        event['sqlstate'] = state
        try:
            detail = json.loads(exc.diag.message_detail or '{}')
        except (ValueError, TypeError):
            detail = {}
        if trusted_diagnostics and isinstance(detail, dict) and detail.get('event_id') == event['event_id'] and detail.get('sqlstate') == state:
            error = detail
        else:
            kind = {'23514':'CHECK','23502':'NOT NULL','23505':'UNIQUE','23503':'FOREIGN KEY',
                    '23P01':'EXCLUDE','42501':'ACCESS','P1001':'TRIGGER'}.get(state, 'PL/pgSQL' if state.startswith('P') else 'UNKNOWN')
            if state == '42501' and 'row-level security' in (exc.diag.message_primary or ''):
                kind = 'RLS'
            error = {k:event[k] for k in ('event_id','occurred_at','database_name','db_user','db_role','session_id',
                     'backend_pid','client_address','application_name','query_hash')}
            error.update(schema_name=exc.diag.schema_name, table_name=exc.diag.table_name, operation=operation,
                         error_type=kind, constraint_name=exc.diag.constraint_name, sqlstate=state,
                         message_text=f'{kind} operation rejected', detail_text='[REDACTED]', hint_text=None,
                         exception_context=None, safe_context={'values_saved':False,'source':'python_after_rollback'})
        raise
    finally:
        event['duration_ms'] = round((perf_counter()-started)*1000, 3)
        persist(event, error)
