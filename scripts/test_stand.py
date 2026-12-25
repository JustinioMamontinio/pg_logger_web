"""Запускает тесты на выделенной базе Docker Compose."""

import os
import sys
import unittest
from pathlib import Path

from dotenv import dotenv_values

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
config = dotenv_values(root / '.env.stand')
login = dotenv_values(root / '.env.stand.login')
for port_key in ('PG_PORT', 'WEB_PORT'):
    config[port_key] = os.getenv(port_key, config[port_key])
for key in list(os.environ):
    if key.startswith(('DB_', 'APP_PASSWORD')):
        del os.environ[key]
os.environ.update(
    {
        'DB_HOST': '127.0.0.1',
        'DB_PORT': config['PG_PORT'],
        'DB_NAME': 'coursework_db',
        'DB_USER': 'coursework_app',
        'DB_PASSWORD': config['APP_DB_PASSWORD'],
        'DB_LOG_USER': 'coursework_logger',
        'DB_LOG_PASSWORD': config['LOG_DB_PASSWORD'],
        'TEST_ADMIN_PASSWORD': config['POSTGRES_PASSWORD'],
        'FLASK_SECRET_KEY': config['FLASK_SECRET_KEY'],
        'APP_PASSWORD_HASH': config['APP_PASSWORD_HASH'],
        'TEST_WEB_URL': 'http://127.0.0.1:' + config['WEB_PORT'],
        'TEST_WEB_PASSWORD': login['APP_PASSWORD'],
        'SQL_LOG_PATH': str(root / 'artifacts/test-sql.jsonl'),
        'CONNECTION_STORE': str(root / 'artifacts/test-connections.sqlite3'),
    }
)
suite = unittest.defaultTestLoader.discover(str(root / 'tests'))
(root / 'artifacts').mkdir(exist_ok=True)
with (root / 'artifacts/test-results.txt').open('w', encoding='utf-8') as report:
    result = unittest.TextTestRunner(stream=report, verbosity=2).run(suite)
print((root / 'artifacts/test-results.txt').read_text(encoding='utf-8'))
sys.exit(not result.wasSuccessful())
