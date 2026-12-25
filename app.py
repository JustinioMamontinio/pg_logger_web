import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from itsdangerous import BadSignature, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

import connections
import db
import explorer

load_dotenv(Path(__file__).with_name('.env'))
app = Flask(__name__)
app.secret_key = os.getenv('FLASK_SECRET_KEY') or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE') == 'true',
    MAX_CONTENT_LENGTH=16384,
)
APP_USERNAME = os.getenv('APP_USERNAME', 'admin')
APP_PASSWORD_HASH = os.getenv('APP_PASSWORD_HASH', '')
if not APP_PASSWORD_HASH and os.getenv('APP_PASSWORD'):
    # Для старого локального .env поддерживается пароль, новый стенд хранит только хеш.
    APP_PASSWORD_HASH = generate_password_hash(
        os.environ['APP_PASSWORD'], method='pbkdf2:sha256'
    )


def csrf_token():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_urlsafe(32)
    return session['csrf']


app.jinja_env.globals['csrf_token'] = csrf_token


@app.before_request
def protect_request():
    if request.endpoint not in ('login', 'static', 'health') and not session.get(
        'logged_in'
    ):
        return redirect(url_for('login'))
    if request.method == 'POST':
        expected = session.get('csrf', '')
        if not expected or not hmac.compare_digest(
            expected, request.form.get('csrf_token', '')
        ):
            abort(400, 'Invalid CSRF token')


@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers['Cache-Control'] = 'no-store'
    return response


def query(name, params=()):
    return db.execute(name, params, session_id=session.get('session_id'))


@app.errorhandler(psycopg.Error)
def database_error(exc):
    # Текст исключения и стек вызовов могут раскрыть значения SQL-параметров.
    app.logger.error('Database request failed: sqlstate=%s', exc.sqlstate or '08000')
    return render_template(
        'error.html',
        message='База данных временно недоступна или запрос отклонён. Повторите попытку.',
    ), 503


@app.route('/health')
def health():
    try:
        with db.connect() as conn:
            conn.execute('SELECT 1').fetchone()
        with db.connect(logger=True) as conn:
            conn.execute('SELECT 1').fetchone()
        return jsonify(status='ok', database='connected', logger='connected')
    except psycopg.Error:
        return jsonify(status='unavailable'), 503


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if (
            request.form.get('username') == APP_USERNAME
            and APP_PASSWORD_HASH
            and check_password_hash(APP_PASSWORD_HASH, request.form.get('password', ''))
        ):
            session.clear()
            session.update(logged_in=True, session_id=secrets.token_hex(16))
            return redirect(url_for('browse'))
        flash('Неверный логин или пароль', 'error')
    return render_template('login.html')


@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/')
def index():
    return redirect(url_for('browse'))


LOG_FILTERS = (
    ('since', 'С (UTC)', 'datetime-local'),
    ('until', 'До (UTC, не включая)', 'datetime-local'),
    ('sqlstate', 'SQLSTATE', 'text'),
    ('table', 'Таблица', 'text'),
    ('constraint', 'Ограничение', 'text'),
    ('user', 'Пользователь БД', 'text'),
    ('application', 'Приложение', 'text'),
    ('database', 'База данных', 'text'),
)

STATISTICS_GROUPS = (
    ('По типам', 'by_type', 'error_type'),
    ('По пользователям', 'by_user', 'db_user'),
    ('По приложениям', 'by_application', 'application_name'),
    ('По таблицам и операциям', 'by_table', 'table_name'),
    ('По ограничениям', 'by_constraint', 'constraint_name'),
)


@app.route('/logs')
def logs():
    filters = {key: request.args.get(key, '').strip() for key, _, _ in LOG_FILTERS}
    params = {key: value or None for key, value in filters.items()}
    for key in ('since', 'until'):
        if not params[key]:
            continue
        try:
            date = datetime.fromisoformat(params[key])
        except ValueError:
            abort(400, 'Invalid date')
        params[key] = date if date.tzinfo else date.replace(tzinfo=timezone.utc)

    return render_template(
        'logs.html',
        fields=LOG_FILTERS,
        filters=filters,
        events=query('events', params),
    )


@app.route('/statistics')
def statistics():
    now = datetime.now(timezone.utc)
    timeline = query('timeline', (now - timedelta(days=1), now, 'hour'))
    average = (
        round(sum(row['error_count'] for row in timeline) / len(timeline), 2)
        if timeline
        else 0
    )
    groups = [(title, query(name), key) for title, name, key in STATISTICS_GROUPS]
    return render_template(
        'statistics.html',
        groups=groups,
        repeated=query('repeated'),
        timeline=timeline,
        average=average,
    )


@app.route('/queries')
def queries():
    return render_template('queries.html', events=query('queries'))


@app.route('/connections/add', methods=['GET', 'POST'])
def add_connection():
    if request.method == 'POST':
        try:
            settings = connections.validate(request.form)
            target = {k: v for k, v in settings.items() if k != 'label'}
            target.update(
                application_name='coursework_connection_check',
                connect_timeout=3,
                options='-c statement_timeout=5000',
            )
            db.execute_statement(
                'connection.check',
                'SELECT',
                'SELECT current_database() AS database_name',
                config=target,
                session_id=session.get('session_id'),
            )
            profile = connections.save(settings)
            flash('Подключение проверено и сохранено.', 'success')
            return redirect(url_for('browse', profile=profile))
        except ValueError as exc:
            flash(str(exc), 'error')
        except psycopg.Error:
            flash(
                'Не удалось подключиться. Проверьте сервер, порт, базу, пользователя, пароль и режим SSL.',
                'error',
            )
        except OSError:
            flash('Не удалось сохранить подключение в серверное хранилище.', 'error')
    return render_template('connection_form.html')


# Токен строки действует только для выбранной таблицы в текущем сеансе.
row_signer = URLSafeTimedSerializer(app.secret_key, salt='row')


def row_context(profile, schema, table):
    return {
        'profile': profile,
        'schema': schema,
        'table': table,
        'session_id': session.get('session_id'),
    }


@app.route('/data')
def browse():
    profiles = explorer.profiles()
    profile = request.args.get('profile', 'default')
    if profile not in profiles:
        abort(404)

    page = request.args.get('page', 0, type=int)
    if not 0 <= page <= 100000:
        abort(400)
    target = explorer.config(profiles[profile])
    sid = session.get('session_id')
    tables = explorer.tables(target, sid)
    schema, table = request.args.get('schema'), request.args.get('table')

    info, records, more = None, [], False
    if schema and table:
        try:
            info = explorer.metadata(target, schema, table, sid, available=tables)
        except LookupError:
            abort(404)
        records = explorer.rows(target, info, page, sid)
        more = len(records) > explorer.PAGE_SIZE
        records = records[: explorer.PAGE_SIZE]
        if info['editable']:
            context = row_context(profile, schema, table)
            for row in records:
                row[info['token_alias']] = row_signer.dumps(
                    {
                        **context,
                        'key': {key: row[key] for key in info['keys']},
                        'version': row[info['version_alias']],
                    }
                )

    profile_labels = {
        key: f"{settings.get('label', key)} · {settings['dbname']}"
        for key, settings in profiles.items()
    }
    return render_template(
        'data.html',
        profiles=profile_labels,
        profile=profile,
        tables=tables,
        info=info,
        records=records,
        page=page,
        page_size=explorer.PAGE_SIZE,
        more=more,
    )


def read_row_identity(token, context):
    try:
        identity = row_signer.loads(token, max_age=3600)
    except BadSignature:
        abort(400, 'Row selection expired; reload table')
    if any(identity.get(key) != value for key, value in context.items()):
        abort(400)
    return identity['key'], identity['version']


def form_values(form, columns):
    values = {}
    for index, column in enumerate(columns):
        mode = form.get(f'mode_{index}', 'omit')
        if mode == 'value':
            values[column['name']] = form.get(f'value_{index}', '')
        elif mode == 'null':
            values[column['name']] = None
        elif mode != 'omit':
            abort(400)
    return values


@app.route('/data/change', methods=['GET', 'POST'])
def change_row():
    args = request.form if request.method == 'POST' else request.args
    profile = args.get('profile', 'default')
    schema, table = args.get('schema', ''), args.get('table', '')
    action = args.get('action', 'INSERT')
    profiles = explorer.profiles()
    if profile not in profiles or action not in explorer.WRITE_ACTIONS:
        abort(400)

    target = explorer.config(profiles[profile])
    sid = session.get('session_id')
    try:
        info = explorer.metadata(target, schema, table, sid)
    except LookupError:
        abort(404)
    if not info['editable']:
        abort(403)

    token = args.get('token', '')
    key, version = None, None
    initial = {}
    if action != 'INSERT':
        key, version = read_row_identity(token, row_context(profile, schema, table))
        if request.method == 'GET':
            initial = explorer.read_row(target, info, key, version, sid)
            if initial is None:
                abort(404)

    if request.method == 'POST':
        values = {} if action == 'DELETE' else form_values(args, info['columns'])
        try:
            explorer.mutate(target, info, action, values, key, version, sid)
        except ValueError:
            flash(
                'Выбраны недоступные поля или операция. Обновите структуру таблицы.',
                'error',
            )
        except psycopg.Error as exc:
            state = exc.sqlstate or '08000'
            flash(
                f'Операция отклонена: {state}. При конфликте изменений обновите таблицу. '
                'Событие передано в журнал.',
                'error',
            )
        else:
            flash('Операция выполнена', 'success')
            return redirect(
                url_for('browse', profile=profile, schema=schema, table=table)
            )
    return render_template(
        'row_form.html',
        profile=profile,
        info=info,
        action=action,
        token=token,
        initial=initial,
    )


if __name__ == '__main__':
    app.run(host='127.0.0.1', debug=False)
