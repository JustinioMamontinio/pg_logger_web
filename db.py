"""Параметризованные запросы и аудит без значений параметров, сохраняемый после отката."""

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from time import perf_counter
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb


def parameterized_sql(statement):
    # psycopg воспринимает знак процента как часть плейсхолдера даже внутри идентификатора.
    if isinstance(statement, sql.Identifier):
        return statement.as_string().replace('%', '%%')
    if isinstance(statement, sql.Composed):
        return ''.join(parameterized_sql(part) for part in statement)
    return statement if isinstance(statement, str) else statement.as_string()


# Запросы веб-интерфейса.
QUERIES = {
    'events': '''SELECT * FROM app_log.constraint_violation_log
        WHERE (%(since)s::timestamptz IS NULL OR occurred_at >= %(since)s)
        AND (%(until)s::timestamptz IS NULL OR occurred_at < %(until)s)
        AND (%(sqlstate)s::text IS NULL OR sqlstate = %(sqlstate)s)
        AND (%(table)s::text IS NULL OR table_name = %(table)s)
        AND (%(constraint)s::text IS NULL OR constraint_name = %(constraint)s)
        AND (%(user)s::text IS NULL OR db_user = %(user)s)
        AND (%(application)s::text IS NULL OR application_name = %(application)s)
        AND (%(database)s::text IS NULL OR database_name = %(database)s)
        ORDER BY occurred_at DESC LIMIT 200''',
    'by_type': 'SELECT * FROM app_log.errors_by_type ORDER BY error_count DESC',
    'by_user': 'SELECT * FROM app_log.errors_by_user ORDER BY error_count DESC',
    'by_application': 'SELECT * FROM app_log.errors_by_application ORDER BY error_count DESC',
    'by_table': 'SELECT * FROM app_log.errors_by_table ORDER BY error_count DESC',
    'by_constraint': 'SELECT * FROM app_log.errors_by_constraint ORDER BY error_count DESC',
    'repeated': 'SELECT * FROM app_log.repeated_errors ORDER BY error_count DESC LIMIT 100',
    'timeline': 'SELECT * FROM app_log.error_timeline(%s,%s,%s)',
    'queries': 'SELECT * FROM app_log.query_log ORDER BY occurred_at DESC LIMIT 200',
}

ERROR_TYPES = {
    '23514': 'CHECK',
    '23502': 'NOT NULL',
    '23505': 'UNIQUE',
    '23503': 'FOREIGN KEY',
    '23P01': 'EXCLUDE',
    '42501': 'ACCESS',
    'P1001': 'TRIGGER',
}


def db_config(logger=False):
    # У журнала отдельная роль. Сервер и база по умолчанию берутся из настроек приложения.
    def setting(key, default):
        return (
            os.getenv('DB_LOG_' + key, os.getenv('DB_' + key, default))
            if logger
            else os.getenv('DB_' + key, default)
        )

    return dict(
        host=setting('HOST', 'localhost'),
        port=setting('PORT', '5432'),
        dbname=setting('NAME', 'coursework_db'),
        user=os.getenv('DB_LOG_USER', 'coursework_logger')
        if logger
        else os.getenv('DB_USER', 'coursework_app'),
        password=os.getenv('DB_LOG_PASSWORD', '')
        if logger
        else os.getenv('DB_PASSWORD', ''),
        application_name='coursework_logger' if logger else 'coursework_web_service',
        connect_timeout=3,
        options='-c statement_timeout=5000 -c lock_timeout=2000',
    )


def connect(logger=False):
    return psycopg.connect(**db_config(logger), row_factory=dict_row)


def audit_logger():
    logger = logging.getLogger('coursework.sql')
    if not logger.handlers:
        path = Path(
            os.getenv('SQL_LOG_PATH', str(Path(__file__).parent / 'logs/sql.jsonl'))
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            path, maxBytes=5_000_000, backupCount=5, encoding='utf-8'
        )
        handler.setFormatter(logging.Formatter('%(message)s'))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def persist(query, error=None):
    """При отказе аудита сохраняет исходный результат операции."""
    try:
        audit_logger().info(
            json.dumps(
                {'query': query, 'error': error}, ensure_ascii=False, default=str
            )
        )
    except Exception:
        logging.getLogger(__name__).error(
            'Local SQL audit unavailable; event_id=%s', query['event_id']
        )
    try:
        with connect(logger=True) as conn:
            if error:
                conn.execute('SELECT app_log.persist_event(%s)', (Jsonb(error),))
            conn.execute('SELECT app_log.persist_query(%s)', (Jsonb(query),))
    except psycopg.Error as exc:
        # Стек вызовов не сохраняется, поскольку ошибка PostgreSQL может содержать входные данные.
        logging.getLogger(__name__).error(
            'Database audit unavailable; event_id=%s sqlstate=%s',
            query['event_id'],
            exc.sqlstate,
        )


def execute(name, params=(), *, session_id=None):
    return execute_statement(
        name, 'SELECT', QUERIES[name], params, session_id=session_id
    )


def error_event(event, exc, trusted_diagnostics):
    state = event['sqlstate']
    if trusted_diagnostics:
        try:
            detail = json.loads(exc.diag.message_detail or '{}')
        except ValueError:
            detail = None
        if (
            isinstance(detail, dict)
            and detail.get('event_id') == event['event_id']
            and detail.get('sqlstate') == state
        ):
            return detail

    kind = ERROR_TYPES.get(state, 'PL/pgSQL' if state.startswith('P') else 'UNKNOWN')
    if state == '42501' and 'row-level security' in (exc.diag.message_primary or ''):
        kind = 'RLS'
    error = {
        field: event[field]
        for field in (
            'event_id',
            'occurred_at',
            'database_name',
            'db_user',
            'db_role',
            'session_id',
            'backend_pid',
            'client_address',
            'query_hash',
            'application_name',
            'operation',
            'sqlstate',
        )
    }
    error.update(
        schema_name=exc.diag.schema_name,
        table_name=exc.diag.table_name,
        error_type=kind,
        constraint_name=exc.diag.constraint_name,
        message_text=f'{kind} operation rejected',
        detail_text='[REDACTED]',
        hint_text=None,
        exception_context=None,
        safe_context={'values_saved': False, 'source': 'python_after_rollback'},
    )
    return error


def execute_statement(
    name,
    operation,
    statement,
    params=(),
    *,
    session_id=None,
    config=None,
    expect_one=False,
):
    """Выполняет запрос. Имена формируются через psycopg.sql, значения передаются параметрами."""
    started = perf_counter()
    trusted_diagnostics = config is None
    if config is None:
        config = db_config()
    template = statement if isinstance(statement, str) else statement.as_string()
    event = dict(
        event_id=str(uuid4()),
        occurred_at=datetime.now(timezone.utc).isoformat(),
        query_hash=hashlib.sha256(template.encode()).hexdigest(),
        query_name=name,
        operation=operation,
        duration_ms=0,
        success=False,
        row_count=None,
        sqlstate=None,
        database_name=config['dbname'],
        db_user=config['user'],
        db_role=config['user'],
        session_id=session_id or str(uuid4()),
        backend_pid=None,
        client_address=None,
        application_name=config['application_name'],
    )
    error = None
    try:
        with psycopg.connect(**config, row_factory=dict_row) as conn:
            origin = conn.execute('''SELECT current_database() AS database_name, session_user AS db_user,
                current_user AS db_role, pg_backend_pid() AS backend_pid, inet_client_addr()::text AS client_address''').fetchone()
            event.update(origin)
            conn.execute(
                "SELECT set_config('app.event_id',%s,true),set_config('app.session_id',%s,true),set_config('app.query_hash',%s,true)",
                (event['event_id'], event['session_id'], event['query_hash']),
            )
            cursor = conn.execute(parameterized_sql(statement), params)
            rows = cursor.fetchall() if cursor.description else []
            event['row_count'] = cursor.rowcount
            if expect_one and cursor.rowcount != 1:
                raise psycopg.errors.SerializationFailure(
                    'Row changed or is no longer visible'
                )
        event['success'] = True  # Операция считается успешной после фиксации транзакции.
        return rows
    except psycopg.Error as exc:
        event['sqlstate'] = exc.sqlstate or '08000'
        error = error_event(event, exc, trusted_diagnostics)
        raise
    finally:
        event['duration_ms'] = round((perf_counter() - started) * 1000, 3)
        persist(event, error)
