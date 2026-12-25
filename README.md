# PostgreSQL Logger

Веб-интерфейс для работы с таблицами PostgreSQL и регистрации ошибок ограничений. Начните с базы магазина электроники: `public.products` содержит товары, а `public.suppliers` — поставщиков.

## Стенд

Нужны Docker Desktop с Linux engine и Python 3.10 или новее. Из каталога проекта:

```powershell
python -m venv ..\.venv
..\.venv\Scripts\python.exe -m pip install -r requirements.txt
..\.venv\Scripts\python.exe scripts/init_stand.py
$env:COURSEWORK_PGDATA = '/var/lib/postgresql/data/pgdata'
docker compose -p coursework-defense --env-file .env.stand up -d --build --wait
```

Откройте [приложение](http://127.0.0.1:18080). Логин — `admin`, пароль находится в локальном `.env.stand.login`. Порты базы и веб-интерфейса задаются в `.env.stand`. Команда `docker compose -p coursework-defense --env-file .env.stand --profile monitoring down` останавливает стенд и сохраняет тома.

Схемы создаются при первой инициализации PostgreSQL. На уже созданном стенде обновлённый SQL можно применить без пересоздания томов:

```powershell
docker compose -p coursework-defense --env-file .env.stand exec -T db psql -U postgres -d coursework_db -v ON_ERROR_STOP=1 -f /opt/coursework/sql/01_setup.sql
```

## Проверка

```powershell
.\Test-Defense.ps1
```

Скрипт создаёт временный стенд, запускает 30 интеграционных тестов и сохраняет протокол в `artifacts/test-results.txt`. Его база и журналы отделены от стенда защиты.

Для ручной проверки в разделе «Базы и таблицы» выберите «Магазин электроники». Добавьте товар с новым артикулом и существующим ID поставщика. Повторный артикул даёт SQLSTATE `23505`, нулевая цена — `23514`, неизвестный поставщик — `23503`. В журнале ошибок можно выбрать базу `electronics_shop`. Вкладка «SQL-запросы» показывает результат и длительность операций, а «Статистика» — сводки по всем событиям.

## Подключения и работа с таблицами

Через «Добавить подключение» укажите сервер, порт, базу, роль, пароль и режим SSL. Профиль сохраняется на сервере в SQLite после проверки подключения. Контейнер обращается к PostgreSQL на Windows-хосте по имени `host.docker.internal`. Хранилище `appstate` содержит данные подключений и сохраняется при пересоздании контейнера.

Профили можно также загрузить из JSON. Скопируйте `connections.example.json` в `connections.json` и добавьте к команде Compose параметры `-f compose.yaml -f compose.connections.yaml`. При локальном запуске путь к JSON задаётся переменной `DB_PROFILES_FILE`. Настройки основного и логирующего соединений приведены в `.env.example`.

Список таблиц и форма строятся по каталогу PostgreSQL. Для изменения строки используются её первичный ключ и версия `xmin`. В таблице без ключа используются `ctid`, `tableoid` и `xmin`. При изменении строки другим сеансом её нужно выбрать заново. Представления доступны для чтения. В форме «Не передавать» означает DEFAULT при вставке и сохранение прежнего значения при обновлении. Значения вводятся в текстовом формате PostgreSQL.

## Что смотреть в коде

| Файл | Назначение |
| --- | --- |
| `app.py` | Веб-маршруты, формы и проверка сессии |
| `explorer.py` | Чтение каталога и построение SQL для выбранной таблицы |
| `db.py` | Выполнение запросов, обработка ошибок и сохранение аудита |
| `connections.py` | Проверка и сохранение профилей в SQLite |
| `sql/01_setup.sql` | Таблицы аудита, PL/pgSQL, права и аналитические представления |
| `tests/` | Проверки веб-интерфейса и базы, включая вызовы PL/pgSQL |

Названия объектов оформляются как SQL-идентификаторы, значения передаются параметрами. PostgreSQL применяет права роли, RLS и ограничения. Ошибка сохраняется отдельным соединением после отката. Аудит хранит базу-источник, SQLSTATE, идентификатор события и хеш шаблона. Параметры формы и сырой текст диагностики исключены из прикладной записи. События пишутся в таблицы `app_log` и в локальный JSONL.

## Grafana Loki

Профиль `monitoring` запускает Grafana, Loki и Alloy в общей сети Compose:

```powershell
..\.venv\Scripts\python.exe scripts/init_stand.py
docker compose -p coursework-defense --env-file .env.stand --profile monitoring up -d --wait
Invoke-RestMethod http://127.0.0.1:13100/ready
```

Откройте [Grafana](http://127.0.0.1:3001). Для первого входа используйте `admin` и значение `GRAFANA_ADMIN_PASSWORD` из `.env.stand`. Скрипт добавляет этот пароль и в уже существующий файл. После первого запуска учётная запись и настройки хранятся в томе `grafanadata`. Порт можно задать переменной `GRAFANA_PORT`.

Источник Loki с внутренним адресом `http://loki:3100` создаётся автоматически. В Grafana откройте **Explore** и выберите **Loki**. Alloy передаёт аудит приложения в поток `coursework-sql`, а структурированные события PostgreSQL — в `coursework-postgres`. Loki хранит записи семь дней.

Пример фильтра ошибок магазина в Explore:

```logql
{job="coursework-sql"} | json db="query.database_name", success="query.success" | db="electronics_shop" | success="false"
```
