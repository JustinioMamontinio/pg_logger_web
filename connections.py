"""Server-only connection store. Credentials never enter cookies or HTML."""
import os
import sqlite3
from pathlib import Path
from uuid import uuid4

FIELDS = ('label', 'host', 'port', 'dbname', 'user', 'password', 'sslmode')


def store():
    path = Path(os.getenv('CONNECTION_STORE', str(Path(__file__).parent / 'state/connections.sqlite3')))
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    try:
        path.chmod(0o600)
        conn.execute('''CREATE TABLE IF NOT EXISTS connections (
            id TEXT PRIMARY KEY, label TEXT NOT NULL, host TEXT NOT NULL,
            port INTEGER NOT NULL, dbname TEXT NOT NULL, user TEXT NOT NULL,
            password TEXT NOT NULL, sslmode TEXT NOT NULL)''')
        conn.commit()
        return conn
    except Exception:
        conn.close()
        raise


def all_profiles():
    conn = store()
    try:
        conn.row_factory = sqlite3.Row
        return {r['id']: {field: r[field] for field in FIELDS}
                for r in conn.execute('SELECT * FROM connections ORDER BY label,id')}
    finally:
        conn.close()


def validate(form):
    values = {k: form.get(k, '') if k == 'password' else form.get(k, '').strip() for k in FIELDS}
    for key in ('label', 'host', 'dbname', 'user'):
        if not values[key] or len(values[key]) > 255 or '\x00' in values[key]:
            raise ValueError('Заполните название, сервер, базу данных и пользователя (до 255 символов).')
    # Accept TCP hostnames/IPs only, not libpq socket paths or multiple hosts.
    if any(c in values['host'] for c in '/\\,= \t\r\n'):
        raise ValueError('Укажите имя сервера или IP-адрес без URL и номера порта.')
    try:
        values['port'] = int(values['port'])
        if not 1 <= values['port'] <= 65535:
            raise ValueError()
    except ValueError:
        raise ValueError('Порт должен быть числом от 1 до 65535.') from None
    if values['sslmode'] not in ('disable', 'prefer', 'require', 'verify-ca', 'verify-full'):
        raise ValueError('Выберите допустимый режим SSL.')
    if len(values['password']) > 4096 or '\x00' in values['password']:
        raise ValueError('Недопустимый пароль.')
    return values


def save(values):
    identity = 'saved_' + uuid4().hex
    conn = store()
    try:
        with conn:
            conn.execute('INSERT INTO connections VALUES (?,?,?,?,?,?,?,?)',
                         (identity, *(values[k] for k in FIELDS)))
        return identity
    finally:
        conn.close()
