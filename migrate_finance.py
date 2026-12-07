"""Explicit additive migration. A successful, readable backup is mandatory."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
from datetime import datetime

import psycopg2
from psycopg2.extras import RealDictCursor

ROOT=Path(__file__).resolve().parent


def migrate(conn,admin_name='admin'):
    from commissions import ensure_commissions_schema
    from finance import sync_entries
    ensure_commissions_schema(conn)
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM users WHERE username=%s AND role='admin'",(admin_name,))
        admin=cur.fetchone()
        if not admin:
            raise ValueError('Compte administrateur cible introuvable.')
        cur.execute((ROOT/'finance_migration.sql').read_text(encoding='utf-8'))
        cur.execute("SELECT set_config('crm.actor','migration-finance',true)")
        cur.execute('UPDATE finance_settings SET admin_id=%s WHERE id=1 AND admin_id IS NULL',(admin['id'],))
        sync_entries(cur)
    conn.commit()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--local',action='store_true',help='Use only the existing loopback local CRM database')
    parser.add_argument('--admin',default='admin')
    args=parser.parse_args()
    if args.local:
        import local_crm
        config=local_crm.load_config()
        backup=local_crm.backup(config)
        conn=psycopg2.connect(host='127.0.0.1',port=config['db_port'],user=config['db_user'],
            password=config['db_password'],dbname=config['db_name'],cursor_factory=RealDictCursor)
    else:
        dsn=os.environ.get('DATABASE_URL')
        if not dsn:
            raise SystemExit('DATABASE_URL requis, ou utilisez --local.')
        pg_dump=shutil.which('pg_dump')
        pg_restore=shutil.which('pg_restore')
        if not pg_dump or not pg_restore:
            raise SystemExit('pg_dump et pg_restore requis pour une sauvegarde vérifiable.')
        folder=ROOT/'instance'/'finance_backups'
        folder.mkdir(parents=True,exist_ok=True)
        backup=folder/(datetime.now().strftime('%Y%m%d-%H%M%S-%f')+'.dump')
        env=dict(os.environ,PGDATABASE=dsn)
        subprocess.run([pg_dump,'-Fc','-f',str(backup)],env=env,check=True,capture_output=True)
        subprocess.run([pg_restore,'--list',str(backup)],check=True,capture_output=True)
        conn=psycopg2.connect(dsn,cursor_factory=RealDictCursor)
    try:
        migrate(conn,args.admin)
    finally:
        conn.close()
    print('Migration terminée. Sauvegarde :',backup)


if __name__=='__main__':
    main()
