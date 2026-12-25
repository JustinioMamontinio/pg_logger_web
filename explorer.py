"""Редактор таблиц PostgreSQL по метаданным. Работает с правами текущей роли."""

import json
import os

from psycopg import sql

import connections
import db

PAGE_SIZE = 50
TABLE_KINDS = {'r', 'p'}
WRITE_ACTIONS = {'INSERT', 'UPDATE', 'DELETE'}


def profiles():
    default = db.db_config()
    result = {'default': {**default, 'label': 'Основная база'}}
    if os.getenv('ENABLE_ELECTRONICS_DEMO') == '1':
        result['electronics_demo'] = {
            **default,
            'label': 'Магазин электроники',
            'dbname': 'electronics_shop',
        }
    path = os.getenv('DB_PROFILES_FILE')
    if path:
        with open(path, encoding='utf-8') as source:
            configured = json.load(source)
        for name, settings in configured.items():
            if name in result:
                raise ValueError('Connection profile name is reserved')
            allowed = {
                'label',
                'host',
                'port',
                'dbname',
                'user',
                'password',
                'sslmode',
                'sslrootcert',
            }
            if set(settings) - allowed:
                raise ValueError('Unsupported connection setting')
            result[name] = settings
    result.update(connections.all_profiles())
    return result


def config(settings):
    """Собирает параметры подключения из загруженного профиля."""
    return {
        **{key: value for key, value in settings.items() if key != 'label'},
        'application_name': 'coursework_explorer',
        'connect_timeout': 3,
        'options': '-c statement_timeout=5000 -c lock_timeout=2000 -c timezone=UTC',
    }


def run(
    target,
    name,
    statement,
    params=(),
    *,
    operation='SELECT',
    sid=None,
    expect_one=False,
):
    return db.execute_statement(
        f'explorer.{name}',
        operation,
        statement,
        params,
        config=target,
        session_id=sid,
        expect_one=expect_one,
    )


def tables(target, sid=None):
    return run(
        target,
        'tables',
        """
        SELECT n.nspname AS schema, c.relname AS name, c.relkind,
            has_table_privilege(c.oid, 'INSERT') AS can_insert,
            has_table_privilege(c.oid, 'DELETE') AS can_delete
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p', 'v', 'm')
            AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'app_log')
            AND n.nspname NOT LIKE 'pg_toast%%'
            AND n.nspname NOT LIKE 'pg_temp%%'
            AND has_schema_privilege(n.oid, 'USAGE')
            AND has_table_privilege(c.oid, 'SELECT')
        ORDER BY n.nspname, c.relname
    """,
        sid=sid,
    )


def unique_alias(name, used):
    """Выбирает имя служебного поля без совпадений с именами столбцов."""
    while name in used:
        name += '_'
    used.add(name)
    return name


def metadata(target, schema, table, sid=None, *, available=None):
    if available is None:
        available = tables(target, sid)
    relation = next(
        (
            item
            for item in available
            if item['schema'] == schema and item['name'] == table
        ),
        None,
    )
    if relation is None:
        raise LookupError('Table unavailable')

    columns = run(
        target,
        'columns',
        """
        SELECT a.attname AS name, format_type(a.atttypid, a.atttypmod) AS type,
            a.attnotnull AS required, a.attidentity AS identity, a.attgenerated AS generated,
            pg_get_expr(d.adbin, d.adrelid) AS default_value,
            EXISTS (
                SELECT 1 FROM pg_index AS i
                WHERE i.indrelid = c.oid AND i.indisprimary
                    AND a.attnum = ANY(i.indkey[:i.indnkeyatts - 1])
            ) AS pk,
            has_column_privilege(c.oid, a.attnum, 'INSERT') AS can_insert,
            has_column_privilege(c.oid, a.attnum, 'UPDATE') AS can_update
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        JOIN pg_attribute AS a ON a.attrelid = c.oid
        LEFT JOIN pg_attrdef AS d ON d.adrelid = c.oid AND d.adnum = a.attnum
        WHERE n.nspname = %s AND c.relname = %s AND a.attnum > 0 AND NOT a.attisdropped
        ORDER BY a.attnum
    """,
        (schema, table),
        sid=sid,
    )

    editable = relation['relkind'] in TABLE_KINDS
    for column in columns:
        writable = editable and not (column['identity'] or column['generated'])
        column['can_insert'] = writable and column['can_insert']
        column['can_update'] = writable and column['can_update']

    used = {column['name'] for column in columns}
    keys = [column['name'] for column in columns if column['pk']]
    info = {
        **relation,
        'columns': columns,
        'keys': keys,
        'editable': editable,
        'can_insert': editable and relation['can_insert'],
        'can_update': any(column['can_update'] for column in columns),
        'can_delete': editable and relation['can_delete'],
        'version_alias': unique_alias('__version', used),
        'token_alias': unique_alias('__token', used),
        'physical_key': editable and not keys,
    }
    if info['physical_key']:
        info['ctid_alias'] = unique_alias('__row_ctid', used)
        info['tableoid_alias'] = unique_alias('__row_tableoid', used)
        keys.extend((info['ctid_alias'], info['tableoid_alias']))
    return info


def relation_name(info):
    return sql.Identifier(info['schema'], info['name'])


def text_columns(info):
    # Текстовый формат позволяет прочитать и записать массивы, диапазоны, JSON, даты, UUID и числа PostgreSQL.
    return sql.SQL(', ').join(
        sql.SQL('{0}::text AS {0}').format(sql.Identifier(column['name']))
        for column in info['columns']
    )


def row_condition(info, key, version):
    if set(key or {}) != set(info['keys']):
        raise ValueError('Invalid row identity')
    if info['physical_key']:
        condition = sql.SQL('ctid = %s::tid AND tableoid = %s::oid')
    else:
        condition = sql.SQL(' AND ').join(
            sql.SQL('{} = %s').format(sql.Identifier(name)) for name in info['keys']
        )
    params = [key[name] for name in info['keys']]
    return condition + sql.SQL(' AND xmin::text = %s'), [*params, version]


def rows(target, info, page=0, sid=None):
    fields = text_columns(info)
    if info['editable']:
        fields += sql.SQL(', xmin::text AS {}').format(
            sql.Identifier(info['version_alias'])
        )
    if info['physical_key']:
        fields += sql.SQL(', ctid::text AS {}, tableoid::text AS {}').format(
            sql.Identifier(info['ctid_alias']),
            sql.Identifier(info['tableoid_alias']),
        )
    order = sql.SQL('')
    if info['keys']:
        order = sql.SQL(' ORDER BY {}').format(
            sql.SQL(', ').join(map(sql.Identifier, info['keys']))
        )

    statement = sql.SQL('SELECT {} FROM {}{} LIMIT %s OFFSET %s').format(
        fields,
        relation_name(info),
        order,
    )
    return run(target, 'rows', statement, (PAGE_SIZE + 1, page * PAGE_SIZE), sid=sid)


def read_row(target, info, key, version, sid=None):
    condition, params = row_condition(info, key, version)
    statement = sql.SQL('SELECT {} FROM {} WHERE {}').format(
        text_columns(info),
        relation_name(info),
        condition,
    )
    found = run(target, 'row', statement, params, sid=sid)
    return found[0] if found else None


def mutate(target, info, action, values, key=None, version=None, sid=None):
    if action not in WRITE_ACTIONS or not info['editable']:
        raise ValueError('Invalid action for this relation')
    if action != 'DELETE':
        permission = 'can_insert' if action == 'INSERT' else 'can_update'
        writable = {column['name'] for column in info['columns'] if column[permission]}
        if set(values) - writable:
            raise ValueError('Column is not writable')

    relation = relation_name(info)
    params = list(values.values())
    if action == 'INSERT':
        if values:
            columns = sql.SQL(', ').join(map(sql.Identifier, values))
            placeholders = sql.SQL(', ').join(sql.Placeholder() for _ in values)
            statement = sql.SQL('INSERT INTO {} ({}) VALUES ({})').format(
                relation,
                columns,
                placeholders,
            )
        else:
            statement = sql.SQL('INSERT INTO {} DEFAULT VALUES').format(relation)
    else:
        condition, row_params = row_condition(info, key, version)
        if action == 'UPDATE':
            if not values:
                raise ValueError('No columns selected')
            assignments = sql.SQL(', ').join(
                sql.SQL('{} = %s').format(sql.Identifier(name)) for name in values
            )
            statement = sql.SQL('UPDATE {} SET {} WHERE {}').format(
                relation,
                assignments,
                condition,
            )
            params += row_params
        else:
            statement = sql.SQL('DELETE FROM {} WHERE {}').format(relation, condition)
            params = row_params

    return run(
        target,
        action.lower(),
        statement,
        params,
        operation=action,
        sid=sid,
        expect_one=True,
    )
