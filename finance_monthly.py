"""Idempotent month-end billing snapshots. Run daily from Render cron."""
import os
from datetime import date,timedelta
from calendar import monthrange
import psycopg2
from psycopg2.extras import RealDictCursor
from finance import load_rows,encoded,sync_entries
from finance_core import shifted,summarize


def close_month(conn,today=None):
    today=today or date.today()
    last=today.replace(day=1)-timedelta(days=1)
    with conn.cursor() as cur:
        cur.execute("SELECT set_config('crm.actor','monthly-finance-job',true)")
        cur.execute('SELECT * FROM finance_settings WHERE id=1')
        settings=dict(cur.fetchone())
        sync_entries(cur)
        # A run at the beginning of October prepares billing for September signatures.
        args={'year':str(last.year),'month':str(last.month),'view':'global'}
        rows=load_rows(cur,{'id':settings['admin_id'],'role':'admin'},args,settings)
        snapshot={'signature_month':str(last.replace(day=1)),'totals':summarize(rows),'rows':rows}
        cur.execute('INSERT INTO finance_monthly_runs(period,snapshot) VALUES(%s,%s) ON CONFLICT(period) DO NOTHING',
                    (last.replace(day=1),encoded(snapshot)))
    conn.commit()
    return last.replace(day=1)


if __name__=='__main__':
    with psycopg2.connect(os.environ['DATABASE_URL'],cursor_factory=RealDictCursor) as connection:
        print('Synthèse mensuelle disponible :',close_month(connection))
