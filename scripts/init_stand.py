"""Create isolated stand secrets without overwriting existing configuration."""
from pathlib import Path
import secrets
from werkzeug.security import generate_password_hash

root = Path(__file__).resolve().parents[1]
target = root / '.env.stand'
if target.exists():
    print('.env.stand already exists; left unchanged')
else:
    password = secrets.token_urlsafe(18)
    values = {
        'POSTGRES_PASSWORD': secrets.token_urlsafe(32),
        'APP_DB_PASSWORD': secrets.token_urlsafe(32),
        'LOG_DB_PASSWORD': secrets.token_urlsafe(32),
        'FLASK_SECRET_KEY': secrets.token_urlsafe(48),
        'APP_PASSWORD_HASH': generate_password_hash(password, method='pbkdf2:sha256'),
        'PG_PORT': '15432', 'WEB_PORT': '18080',
    }
    target.write_text(''.join(f"{k}=\'{v}\'\n" for k, v in values.items()), encoding='utf-8')
    (root / '.env.stand.login').write_text(f'APP_USERNAME=admin\nAPP_PASSWORD={password}\n', encoding='utf-8')
    print('Created .env.stand; web credentials are in .env.stand.login')
