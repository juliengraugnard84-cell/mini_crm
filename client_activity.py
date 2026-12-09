"""Shared dossier counts and transparent follow-up prioritization."""
from datetime import date, datetime, timedelta


def pipeline_status(value):
    value = (value or '').strip().lower()
    return value if value in ('en_attente', 'gagne', 'perdu') else 'en_cours'


def client_counts(rows):
    counts = dict(en_cours=0, en_attente=0, gagnes=0, perdus=0, hot=0, total=0)
    for row in rows:
        if (row.get('dossier_category') or '').strip().lower() == 'hot':
            counts['hot'] += 1
            continue
        key = {'gagne': 'gagnes', 'perdu': 'perdus'}.get(pipeline_status(row.get('status')), pipeline_status(row.get('status')))
        counts[key] += 1
        counts['total'] += 1
    return counts


def overdue_pending(conn, user, days=14, today=None):
    today = today or date.today()
    query = '''SELECT c.id,c.name,c.owner_id,c.created_at,u.username AS commercial,
        MAX(a.update_date) FILTER (WHERE a.update_date <= %s) AS last_activity,
        MIN(a.update_date) FILTER (WHERE a.update_date > %s) AS next_activity
        FROM crm_clients c LEFT JOIN users u ON u.id=c.owner_id
        LEFT JOIN client_updates a ON a.client_id=c.id
        WHERE LOWER(TRIM(COALESCE(c.status,'')))='en_attente'
        AND LOWER(TRIM(COALESCE(c.dossier_category,'pipeline')))<>'hot' '''
    params = [today, today]
    if user.get('role') != 'admin':
        query += ' AND c.owner_id=%s'
        params.append(user.get('id'))
    query += ' GROUP BY c.id,c.name,c.owner_id,c.created_at,u.username'
    with conn.cursor() as cur:
        cur.execute(query, tuple(params))
        rows = [dict(row) for row in cur.fetchall()]
    result = []
    for row in rows:
        last = row['last_activity'] or row['created_at']
        if isinstance(last, datetime):
            last = last.date()
        if last is None or last <= today - timedelta(days=days):
            row['inactive_days'] = (today-last).days if last else None
            result.append(row)
    return sorted(result, key=lambda row: (row['last_activity'] or (row['created_at'].date() if isinstance(row['created_at'],datetime) else row['created_at']) or date.min, row['id']))
