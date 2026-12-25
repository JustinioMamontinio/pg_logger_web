"""Серверное хранилище подключений. Учётные данные не передаются в cookie или HTML."""

import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4

FIELDS = ('label', 'host', 'port', 'dbname', 'user', 'password', 'sslmode')


@contextmanager
def store():
    path = Path(
        os.getenv(
            'CONNECTION_STORE', str(Path(__file__).parent / 'state/connections.sqlite3')
        )
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=10)) as conn, conn:
        path.chmod(0o600)
        conn.row_factory = sqlite3.Row
        conn.execute('''CREATE TABLE IF NOT EXISTS connections (
            id TEXT PRIMARY KEY, label TEXT NOT NULL, host TEXT NOT NULL,
            port INTEGER NOT NULL, dbname TEXT NOT NULL, user TEXT NOT NULL,
            password TEXT NOT NULL, sslmode TEXT NOT NULL)''')
        yield conn


def all_profiles():
    with store() as conn:
        return {
            row['id']: {field: row[field] for field in FIELDS}
            for row in conn.execute('SELECT * FROM connections ORDER BY label, id')
        }


def validate(form):
    values = {
        k: form.get(k, '') if k == 'password' else form.get(k, '').strip()
        for k in FIELDS
    }
    for key in ('label', 'host', 'dbname', 'user'):
        if not values[key] or len(values[key]) > 255 or '\x00' in values[key]:
            raise ValueError(
                'Заполните название, сервер, базу данных и пользователя (до 255 символов).'
            )
    # Принимаем одно имя сервера или IP-адрес для подключения по TCP.
    if any(c in values['host'] for c in '/\\,= \t\r\n'):
        raise ValueError('Укажите имя сервера или IP-адрес без URL и номера порта.')
    try:
        values['port'] = int(values['port'])
        if not 1 <= values['port'] <= 65535:
            raise ValueError()
    except ValueError:
        raise ValueError('Порт должен быть числом от 1 до 65535.') from None
    if values['sslmode'] not in (
        'disable',
        'prefer',
        'require',
        'verify-ca',
        'verify-full',
    ):
        raise ValueError('Выберите допустимый режим SSL.')
    if len(values['password']) > 4096 or '\x00' in values['password']:
        raise ValueError('Недопустимый пароль.')
    return values


def save(values):
    identity = 'saved_' + uuid4().hex
    with store() as conn:
        conn.execute(
            'INSERT INTO connections VALUES (?,?,?,?,?,?,?,?)',
            (identity, *(values[field] for field in FIELDS)),
        )
    return identity
