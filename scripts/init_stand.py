"""Создаёт секреты стенда и дополняет существующую конфигурацию."""

import secrets
from pathlib import Path

from dotenv import dotenv_values
from werkzeug.security import generate_password_hash

root = Path(__file__).resolve().parents[1]
target = root / '.env.stand'
if target.exists():
    if 'GRAFANA_ADMIN_PASSWORD' not in dotenv_values(target):
        with target.open('a', encoding='utf-8') as env_file:
            env_file.write(f"\nGRAFANA_ADMIN_PASSWORD='{secrets.token_urlsafe(24)}'\n")
        print('Пароль для первого запуска Grafana добавлен в .env.stand')
    else:
        print('Файл .env.stand уже настроен')
else:
    password = secrets.token_urlsafe(18)
    values = {
        'POSTGRES_PASSWORD': secrets.token_urlsafe(32),
        'APP_DB_PASSWORD': secrets.token_urlsafe(32),
        'LOG_DB_PASSWORD': secrets.token_urlsafe(32),
        'FLASK_SECRET_KEY': secrets.token_urlsafe(48),
        'APP_PASSWORD_HASH': generate_password_hash(password, method='pbkdf2:sha256'),
        'GRAFANA_ADMIN_PASSWORD': secrets.token_urlsafe(24),
        'PG_PORT': '15432',
        'WEB_PORT': '18080',
    }
    target.write_text(
        ''.join(f"{k}='{v}'\n" for k, v in values.items()), encoding='utf-8'
    )
    (root / '.env.stand.login').write_text(
        f'APP_USERNAME=admin\nAPP_PASSWORD={password}\n', encoding='utf-8'
    )
    print('Создан .env.stand. Данные для входа в приложение находятся в .env.stand.login')
