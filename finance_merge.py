"""Merge account ownership without deleting accounts, messages or financial history."""
from psycopg2 import sql
from finance import encoded


def merge_accounts(cur,source_id,target_id):
    if source_id==target_id:
        raise ValueError('Les deux comptes doivent être distincts.')
    cur.execute('SELECT * FROM users WHERE id=ANY(%s) ORDER BY id FOR UPDATE',([source_id,target_id],))
    users={r['id']:dict(r) for r in cur.fetchall()}
    source,target=users.get(source_id),users.get(target_id)
    if not source or not target or source['role']!='commercial' or target['role']!='admin':
        raise ValueError('Choisissez un compte commercial et le compte admin à conserver.')
    cur.execute('SELECT 1 FROM finance_profiles WHERE user_id=%s',(source_id,))
    has_profile=bool(cur.fetchone())
    cur.execute('SELECT 1 FROM finance_profiles WHERE user_id=%s',(target_id,))
    target_profile=bool(cur.fetchone())
    cur.execute('SELECT 1 FROM finance_invoices WHERE user_id=%s LIMIT 1',(source_id,))
    if cur.fetchone():
        raise ValueError('Ce compte possède des factures : rapprochez les séries de numérotation avant fusion.')
    # Read actual columns: historical installations can have different optional modules.
    cur.execute('''SELECT table_name,column_name FROM information_schema.columns
        WHERE table_schema=current_schema()''')
    columns={}
    for row in cur.fetchall():
        columns.setdefault(row['table_name'],set()).add(row['column_name'])
    ownership={
        'crm_clients':['owner_id'], 'cspe_dossiers':['owner_id'],
        'cotations':['created_by'], 'calendar_events':['created_by','assigned_to'],
        'client_hot_followups':['commercial_id'], 'finance_entries':['user_id'],
    }
    counts={}
    # Unique followups must be reconciled, never silently deleted.
    if 'client_hot_followups' in columns:
        cur.execute('''SELECT 1 FROM client_hot_followups a JOIN client_hot_followups b ON a.client_id=b.client_id
            WHERE a.commercial_id=%s AND b.commercial_id=%s LIMIT 1''',(source_id,target_id))
        if cur.fetchone():
            raise ValueError('Des suivis clients communs nécessitent un rapprochement avant fusion.')
    for table,fields in ownership.items():
        for field in fields:
            if field in columns.get(table,set()):
                cur.execute(sql.SQL('UPDATE {} SET {}=%s WHERE {}=%s').format(sql.Identifier(table),sql.Identifier(field),sql.Identifier(field)),(target_id,source_id))
                counts[table+'.'+field]=cur.rowcount
    for table in ('revenus','crm_clients','cspe_dossiers'):
        if 'commercial' in columns.get(table,set()):
            cur.execute(sql.SQL('UPDATE {} SET commercial=%s WHERE commercial=%s').format(sql.Identifier(table)),(target['username'],source['username']))
            counts[table+'.commercial']=cur.rowcount
    if has_profile and not target_profile:
        cur.execute('UPDATE finance_profiles SET user_id=%s WHERE user_id=%s',(target_id,source_id))
    cur.execute('''UPDATE users SET commission_rate=COALESCE(commission_rate,%s),
        direct_commission_rate=COALESCE(direct_commission_rate,%s) WHERE id=%s''',
        (source.get('commission_rate'),source.get('direct_commission_rate'),target_id))
    cur.execute("UPDATE users SET role='inactive' WHERE id=%s",(source_id,))
    cur.execute('INSERT INTO finance_merges(source_id,target_id,source_name) VALUES(%s,%s,%s)',(source_id,target_id,source['username']))
    cur.execute('''INSERT INTO finance_audit(actor,entity,entity_id,old_value,new_value)
        VALUES(current_setting('crm.actor',true),'account_merge',%s,%s,%s)''',
        (str(source_id),encoded({'id':source_id,'username':source['username'],'role':source['role']}),encoded({'target_id':target_id,'counts':counts})))
    return counts
