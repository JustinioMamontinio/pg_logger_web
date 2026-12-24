import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
from dotenv import load_dotenv
from flask import Flask, abort, render_template, request, redirect, url_for, session, flash, jsonify
from werkzeug.security import check_password_hash, generate_password_hash
import db
import explorer
from itsdangerous import URLSafeTimedSerializer, BadSignature

load_dotenv(Path(__file__).with_name('.env'))
app = Flask(__name__)
app.secret_key = os.getenv('FLASK_SECRET_KEY') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
                  SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE') == 'true', MAX_CONTENT_LENGTH=16384)
APP_USERNAME = os.getenv('APP_USERNAME', 'admin')
APP_PASSWORD_HASH = os.getenv('APP_PASSWORD_HASH', '')
if not APP_PASSWORD_HASH and os.getenv('APP_PASSWORD'):
    # Compatibility with existing local .env; new stand stores only the hash.
    APP_PASSWORD_HASH = generate_password_hash(os.environ['APP_PASSWORD'], method='pbkdf2:sha256')


def csrf_token():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_urlsafe(32)
    return session['csrf']


app.jinja_env.globals['csrf_token'] = csrf_token


@app.before_request
def protect_request():
    if request.endpoint not in ('login', 'static', 'health') and not session.get('logged_in'):
        return redirect(url_for('login'))
    if request.method == 'POST':
        expected = session.get('csrf', '')
        if not expected or not hmac.compare_digest(expected, request.form.get('csrf_token', '')):
            abort(400, 'Invalid CSRF token')


@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Content-Security-Policy'] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    response.headers['Cache-Control'] = 'no-store'
    return response


def query(name, params=()):
    return db.execute(name, params, session_id=session.get('session_id'))


@app.errorhandler(psycopg.Error)
def database_error(exc):
    # Raw exception strings/tracebacks may disclose SQL parameter values.
    app.logger.error('Database request failed: sqlstate=%s', exc.sqlstate or '08000')
    return render_template('error.html', message='База данных временно недоступна или запрос отклонён. Повторите попытку.'), 503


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
        if request.form.get('username') == APP_USERNAME and APP_PASSWORD_HASH and check_password_hash(APP_PASSWORD_HASH, request.form.get('password','')):
            session.clear()
            session.update(logged_in=True, username=APP_USERNAME, session_id=secrets.token_hex(16))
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


@app.route('/customers')
def customers():
    return render_template('customers.html', customers=query('customers'))


def validate_customer(form):
    name = form.get('full_name','').strip()
    email = form.get('email','').strip()
    phone = form.get('phone','').strip()
    if not 2 <= len(name) <= 200:
        return None, 'Имя должно содержать от 2 до 200 символов'
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        return None, 'Введите корректный адрес электронной почты'
    if len(phone) > 40:
        return None, 'Телефон должен содержать не более 40 символов'
    return (name, email, phone or None), None


def customer_form(customer=None):
    title = 'Изменение клиента' if customer else 'Добавление клиента'
    if request.method == 'POST':
        values, error = validate_customer(request.form)
        if error:
            flash(error, 'error')
        else:
            try:
                if customer:
                    query('update_customer', (customer['id'], *values))
                else:
                    query('add_customer', values)
                flash('Данные клиента сохранены', 'success')
                return redirect(url_for('customers'))
            except psycopg.Error as exc:
                flash('Операция отклонена. Код ошибки: ' + (exc.sqlstate or '08000') + '. Сведения переданы в журнал.', 'error')
        customer = dict(request.form)
    return render_template('customer_form.html', customer=customer, page_title=title)


@app.route('/customers/add', methods=['GET', 'POST'])
def add_customer():
    return customer_form()


@app.route('/customers/<int:customer_id>/edit', methods=['GET', 'POST'])
def edit_customer(customer_id):
    rows = query('customer', (customer_id,))
    if not rows:
        abort(404)
    return customer_form(rows[0])


@app.route('/logs')
def logs():
    fields = ('since','until','sqlstate','table','constraint','user','application','database')
    filters = {key:request.args.get(key,'').strip() for key in fields}
    params = []
    for key in fields:
        value = filters[key] or None
        if key in ('since','until') and value:
            try:
                parsed = datetime.fromisoformat(value)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                value = parsed.isoformat()
            except ValueError:
                abort(400, 'Invalid date')
        params.extend((value,value))
    now = datetime.now(timezone.utc)
    timeline = query('timeline', (now-timedelta(days=1),now,'hour'))
    return render_template('logs.html', filters=filters, events=query('events_database',params),
        by_type=query('by_type'), by_user=query('by_user'), by_application=query('by_application'),
        by_table=query('by_table'), by_constraint=query('by_constraint'), repeated=query('repeated'),
        timeline=timeline, average=round(sum(r['error_count'] for r in timeline)/len(timeline),2) if timeline else 0)


@app.route('/queries')
def queries():
    return render_template('queries.html', events=query('queries'))


@app.route('/data')
def browse():
    profiles = explorer.profiles()
    profile = request.args.get('profile', 'default')
    if profile not in profiles:
        abort(404)
    sid=session.get('session_id')
    tables=explorer.tables(profile,sid)
    schema=request.args.get('schema')
    table=request.args.get('table')
    info=None
    records=[]
    page=request.args.get('page',0,type=int)
    if not 0 <= page <= 100000:
        abort(400)
    more=False
    if schema and table:
        try:
            info=explorer.metadata(profile,schema,table,sid)
        except LookupError:
            abort(404)
        records=explorer.rows(profile,info,page,sid)
        more=len(records)>50
        records=records[:50]
        signer=URLSafeTimedSerializer(app.secret_key,salt='row')
        for row in records:
            if info['editable']:
                row_token=signer.dumps({'profile':profile,'schema':schema,'table':table,
                    'key':{k:row[k] for k in info['keys']},'version':row[info['version_alias']],
                    'session_id':sid})
                row[info['token_alias']]=row_token
    return render_template('data.html',profiles=profiles,profile=profile,tables=tables,
                           info=info,records=records,page=page,more=more)


@app.route('/data/change',methods=['GET','POST'])
def change_row():
    args=request.form if request.method=='POST' else request.args
    profile=args.get('profile','default')
    schema=args.get('schema','')
    table=args.get('table','')
    action=args.get('action','INSERT')
    if profile not in explorer.profiles() or action not in ('INSERT','UPDATE','DELETE'):
        abort(400)
    sid=session.get('session_id')
    try:
        info=explorer.metadata(profile,schema,table,sid)
    except LookupError:
        abort(404)
    token=args.get('token','')
    identity=None
    initial={}
    if action!='INSERT':
        try:
            identity=URLSafeTimedSerializer(app.secret_key,salt='row').loads(token,max_age=3600)
        except BadSignature:
            abort(400,'Row selection expired; reload table')
        if any(identity.get(k)!=v for k,v in dict(profile=profile,schema=schema,table=table,session_id=sid).items()):
            abort(400)
        if request.method=='GET':
            # Parameterized lookup rather than searching a single page.
            from psycopg import sql
            statement=sql.SQL('SELECT {} FROM {} WHERE {}').format(
                sql.SQL(',').join(sql.SQL('{}::text AS {}').format(sql.Identifier(c['name']),sql.Identifier(c['name'])) for c in info['columns']),
                sql.Identifier(schema,table),
                sql.SQL(' AND ').join(sql.SQL('{}=%s').format(sql.Identifier(k)) for k in info['keys']))
            found=explorer.run(profile,'row',statement,[identity['key'][k] for k in info['keys']],sid=sid)
            if not found:
                abort(404)
            initial=found[0]
    if request.method=='POST':
        values={}
        for i,c in enumerate(info['columns']):
            mode=args.get('mode_'+str(i),'omit')
            if mode not in ('omit','null','value'):
                abort(400)
            if mode!='omit':
                values[c['name']]=None if mode=='null' else args.get('value_'+str(i),'')
        try:
            explorer.mutate(profile,info,action,values,identity['key'] if identity else None,
                            identity['version'] if identity else None,sid)
            flash('Операция выполнена','success')
            return redirect(url_for('browse',profile=profile,schema=schema,table=table))
        except ValueError:
            flash('Выбраны недоступные поля или операция. Обновите структуру таблицы.','error')
        except psycopg.Error as exc:
            flash('Операция отклонена: '+(exc.sqlstate or '08000')+'. При конфликте изменений обновите таблицу. Событие передано в журнал.','error')
    return render_template('row_form.html',profile=profile,info=info,action=action,token=token,initial=initial)


if __name__ == '__main__':
    app.run(host='127.0.0.1', debug=False)
