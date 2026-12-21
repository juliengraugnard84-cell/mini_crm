"""Local installation only. No DATABASE_URL fallback and no migration at Flask startup."""
import argparse
from pathlib import Path
from zipfile import ZipFile

import psycopg2

import local_crm


def migrate(conn):
    with conn:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL lock_timeout = '4s'")
            cur.execute(Path(__file__).with_name('accise_migration.sql').read_text(encoding='utf-8'))
            cur.execute(Path(__file__).with_name('accise_documents.sql').read_text(encoding='utf-8'))
            cur.execute(Path(__file__).with_name('accise_controls.sql').read_text(encoding='utf-8'))
            cur.execute(Path(__file__).with_name('accise_fiscal.sql').read_text(encoding='utf-8'))
            cur.execute(Path(__file__).with_name('accise_cerfa.sql').read_text(encoding='utf-8'))
            cur.execute(Path(__file__).with_name('accise_ai.sql').read_text(encoding='utf-8'))
            cur.execute(Path(__file__).with_name('accise_operations.sql').read_text(encoding='utf-8'))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--local', action='store_true', required=True)
    parser.parse_args()
    config = local_crm.load_config()
    local_crm.start_database(config)
    archive = local_crm.backup(config)
    with ZipFile(archive) as backup:
        if backup.testzip() or not backup.getinfo('database.dump').file_size:
            raise RuntimeError('Sauvegarde locale illisible')
    local_crm.run_pg('pg_restore', ['--list', archive.with_suffix('.dump')], config)
    print('Sauvegarde vérifiée', archive.name)
    conn = psycopg2.connect(host='127.0.0.1', port=config['db_port'], user=config['db_user'],
                            password=config['db_password'], dbname=config['db_name'])
    try:
        migrate(conn)
    finally:
        conn.close()
    print('Migration locale Synergy Accise terminée.')


if __name__ == '__main__':
    main()
