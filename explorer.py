"""Schema-driven PostgreSQL browser. No DDL, privilege escalation or raw client SQL."""
import json
import os
from psycopg import sql
import db
import connections


def profiles():
    result = {'default': {'label': 'Основная база', **db.db_config()}}
    if os.getenv('ENABLE_ELECTRONICS_DEMO') == '1':
        result['electronics_demo'] = {**db.db_config(), 'label': 'Магазин электроники',
                                      'dbname': 'electronics_shop'}
    path = os.getenv('DB_PROFILES_FILE')
    if path:
        with open(path, encoding='utf-8') as source:
            configured = json.load(source)
        for name, settings in configured.items():
            if name in result:
                raise ValueError('Connection profile name is reserved')
            allowed = {'label','host','port','dbname','user','password','sslmode','sslrootcert'}
            if set(settings) - allowed:
                raise ValueError('Unsupported connection setting')
            result[name] = settings
    result.update(connections.all_profiles())
    return result


def config(profile):
    settings = dict(profiles()[profile])
    settings.pop('label', None)
    settings.update(application_name='coursework_explorer', connect_timeout=3,
                    options='-c statement_timeout=5000 -c lock_timeout=2000 -c timezone=UTC')
    return settings


def run(profile, name, statement, params=(), operation='SELECT', sid=None, expect_one=False):
    return db.execute_statement('explorer.'+name, operation, statement, params,
                                config=config(profile), session_id=sid, expect_one=expect_one)


def tables(profile, sid=None):
    return run(profile, 'tables', """SELECT n.nspname AS schema, c.relname AS name,
        c.relkind, has_table_privilege(c.oid,'INSERT') AS can_insert
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE c.relkind IN ('r','p','v','m') AND n.nspname NOT IN ('pg_catalog','information_schema','app_log')
        AND n.nspname NOT LIKE 'pg_toast%%' AND n.nspname NOT LIKE 'pg_temp%%'
        AND has_schema_privilege(n.oid,'USAGE') AND has_table_privilege(c.oid,'SELECT')
        ORDER BY n.nspname,c.relname""", sid=sid)


def metadata(profile, schema, table, sid=None):
    available = tables(profile, sid)
    info = next((t for t in available if t['schema']==schema and t['name']==table), None)
    if not info:
        raise LookupError('Table unavailable')
    columns = run(profile, 'columns', """SELECT a.attname AS name,
        format_type(a.atttypid,a.atttypmod) AS type, t.typname AS base_type,
        a.attnotnull AS required, a.attidentity AS identity, a.attgenerated AS generated,
        pg_get_expr(d.adbin,d.adrelid) AS default_value,
        EXISTS(SELECT 1 FROM pg_index i WHERE i.indrelid=c.oid AND i.indisprimary AND a.attnum=ANY(i.indkey)) AS pk,
        has_column_privilege(c.oid,a.attnum,'INSERT') AS can_insert,
        has_column_privilege(c.oid,a.attnum,'UPDATE') AS can_update
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_attribute a ON a.attrelid=c.oid
        JOIN pg_type t ON t.oid=a.atttypid
        LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
        WHERE n.nspname=%s AND c.relname=%s AND a.attnum>0 AND NOT a.attisdropped
        ORDER BY a.attnum""", (schema,table), sid=sid)
    info['columns'] = columns
    info['version_alias'] = '__version'
    while info['version_alias'] in [c['name'] for c in columns]:
        info['version_alias'] += '_'
    info['token_alias'] = '__token'
    while info['token_alias'] in [c['name'] for c in columns]:
        info['token_alias'] += '_'
    info['keys'] = [c['name'] for c in columns if c['pk']]
    info['physical_key'] = not info['keys'] and info['relkind'] in ('r','p')
    if info['physical_key']:
        used = {c['name'] for c in columns} | {info['version_alias'],info['token_alias']}
        for system_name in ('ctid','tableoid'):
            alias = '__row_' + system_name
            while alias in used:
                alias += '_'
            used.add(alias)
            info[system_name + '_alias'] = alias
            info['keys'].append(alias)
    info['can_update'] = any(c['can_update'] and not c['identity'] and not c['generated'] for c in columns)
    info['editable'] = bool(info['keys']) and info['relkind'] in ('r','p')
    info['can_delete'] = run(profile,'privileges',
        'SELECT has_table_privilege(%s, %s) AS allowed',
        (sql.Identifier(schema,table).as_string(),'DELETE'),sid=sid)[0]['allowed']
    return info


def identity_where(info):
    """A physical key always includes relation OID to disambiguate partitions."""
    if info['physical_key']:
        return sql.SQL('ctid = %s::tid AND tableoid = %s::oid')
    return sql.SQL(' AND ').join(sql.SQL('{} = %s').format(sql.Identifier(k)) for k in info['keys'])


def rows(profile, info, page=0, sid=None):
    relation=sql.Identifier(info['schema'],info['name'])
    # PostgreSQL text output round-trips arrays, ranges, JSON, dates, enums, UUID and numerics.
    fields=sql.SQL(',').join(sql.SQL('{}::text AS {}').format(sql.Identifier(c['name']),sql.Identifier(c['name'])) for c in info['columns'])
    version=sql.SQL(', xmin::text AS {}').format(sql.Identifier(info['version_alias'])) if info['editable'] else sql.SQL('')
    if info['physical_key']:
        fields += sql.SQL(',ctid::text AS {},tableoid::text AS {}').format(
            sql.Identifier(info['ctid_alias']),sql.Identifier(info['tableoid_alias']))
    order=sql.SQL(' ORDER BY {}').format(sql.SQL(',').join(map(sql.Identifier,info['keys']))) if info['keys'] else sql.SQL('')
    statement=sql.SQL('SELECT {}{} FROM {}{} LIMIT %s OFFSET %s').format(fields,version,relation,order)
    return run(profile,'rows',statement,(51,page*50),sid=sid)


def mutate(profile, info, action, values, key=None, version=None, sid=None):
    if action not in ('INSERT','UPDATE','DELETE'):
        raise ValueError('Invalid action')
    relation=sql.Identifier(info['schema'],info['name'])
    if action!='INSERT' and not info['editable']:
        raise ValueError('Primary key required')
    params=[]
    permitted={c['name']:c for c in info['columns'] if not c['identity'] and not c['generated'] and c['can_insert' if action=='INSERT' else 'can_update']}
    if set(values)-set(permitted):
        raise ValueError('Column is not writable')
    if action=='INSERT':
        if values:
            statement=sql.SQL('INSERT INTO {} ({}) VALUES ({})').format(relation,sql.SQL(',').join(map(sql.Identifier,values)),sql.SQL(',').join(sql.Placeholder() for _ in values))
            params=list(values.values())
        else:
            statement=sql.SQL('INSERT INTO {} DEFAULT VALUES').format(relation)
    else:
        if set(key or {})!=set(info['keys']):
            raise ValueError('Invalid primary key')
        where=identity_where(info)
        where+=sql.SQL(' AND xmin::text = %s')
        if action=='UPDATE':
            if not values:
                raise ValueError('No columns selected')
            statement=sql.SQL('UPDATE {} SET {} WHERE {}').format(relation,sql.SQL(',').join(sql.SQL('{} = %s').format(sql.Identifier(k)) for k in values),where)
            params=list(values.values())
        else:
            statement=sql.SQL('DELETE FROM {} WHERE {}').format(relation,where)
        params += [key[k] for k in info['keys']] + [version]
    return run(profile,action.lower(),statement,params,operation=action,sid=sid,expect_one=True)
