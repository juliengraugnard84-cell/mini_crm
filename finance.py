"""Flask financial workspace; explicit migration, server-side ownership, locked writes."""
import json
from collections import defaultdict
from datetime import date
from decimal import Decimal
from functools import wraps

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for, send_file
from psycopg2.extras import Json

from commissions import PERSONAL_SALES, personal_sale
from finance_core import finance_date, money, positive, schedule, period, summarize, invoice_state, CATEGORIES, ADJUSTMENTS, monthly_overview


def payment_month(value):
    # Accept both the month picker and dates submitted by older forms.
    return date.fromisoformat(value + '-01' if len(value) == 7 else value).replace(day=1)


def encoded(value):
    return Json(value, dumps=lambda obj: json.dumps(obj, default=str, ensure_ascii=False))


def sync_entries(cur):
    """Import only once; never rewrite historic rates or manual corrections."""
    cur.execute('''INSERT INTO finance_entries(revenue_id,user_id,category,amount,legacy_status)
        SELECT r.id,u.id,'clients',COALESCE(r.commission_amount_override,round(r.montant::numeric*r.commission_rate/100,2)),
               COALESCE(r.payment_status,'to_invoice')
        FROM revenus r JOIN users u ON u.username=r.commercial
        WHERE r.commission_rate IS NOT NULL AND r.aleo_rate IS NOT NULL AND r.montant>=0
        ON CONFLICT(revenue_id,category) DO NOTHING''')
    # Never overwrite the original ledger during a resynchronization.
    cur.execute('''INSERT INTO finance_entries(revenue_id,user_id,category,amount,legacy_status)
        SELECT r.id,s.admin_id,'team',CASE WHEN lower(btrim(r.commercial)) IN %s THEN 0
            ELSE COALESCE(r.admin_amount_override,round(r.montant::numeric*0.10,2)) END,'to_invoice'
        FROM revenus r CROSS JOIN finance_settings s
        WHERE s.id=1 AND s.admin_id IS NOT NULL AND r.montant>=0
        ON CONFLICT(revenue_id,category) DO NOTHING''', (PERSONAL_SALES,))


def date_basis(args):
    view=args.get('view')
    basis=args.get('basis') or ('payment' if view=='forecast' else 'billing' if view=='billing' else 'accounting')
    if basis not in ('accounting','signature','billing','payment'):
        raise ValueError('Choisissez une date de référence valide.')
    return basis


def load_rows(cur, user, args, settings, *, billing_sheet=False):
    start, end = period(args)
    basis=date_basis(args)
    if basis in ('payment','billing'):
        offset=settings['payment_offset'] if basis=='payment' else settings['billing_offset']
        override = "date_trunc('month',c.payable_on)::date" if basis=='payment' else 'c.billing_on'
        where=[f"COALESCE({override}, (date_trunc('month',r.signed_on)+make_interval(months => %s))::date) BETWEEN %s AND %s"]
        params=[offset,start,end]
    else:
        where, params = [('r.date' if basis=='accounting' else 'r.signed_on')+' BETWEEN %s AND %s'], [start, end]
    if user['role'] != 'admin':
        where += ["e.user_id=%s", "e.category='clients'"]
        params += [user['id']]
    elif args.get('view') == 'mine':
        where += ['e.user_id=%s']
        params += [user['id']]
    if user['role']=='admin' and args.get('beneficiary'):
        where += ['e.user_id=%s']
        params += [int(args['beneficiary'])]
    if args.get('category'):
        if args['category'] not in CATEGORIES:
            raise ValueError('Type de rémunération invalide.')
        where += ['e.category=%s']
        params += [args['category']]
    for field, column in [('commercial', 'r.commercial'), ('supplier', 'r.supplier_name'),
                          ('partner', "COALESCE(c.partner,r.revenue_source)"), ('energy', 'r.energy_type')]:
        if args.get(field):
            where.append(column + '=%s')
            params.append(args[field])
    extra = ''
    if billing_sheet:
        where.extend(["u.role='commercial'", "e.category='clients'", "e.legacy_status='to_invoice'",
                      """NOT EXISTS (SELECT 1 FROM finance_invoice_lines bl
                         JOIN finance_invoices bi ON bi.id=bl.invoice_id
                         WHERE bl.entry_id=e.id AND bi.status<>'cancelled'
                         AND (bi.status='draft' OR bi.kind IN ('standard','balance')))"""])
        extra = """r.commission_rate,
                   (SELECT a.amount FROM finance_entries a
                    WHERE a.revenue_id=e.revenue_id AND a.category='team') AS team_amount,"""
    cur.execute('''SELECT ''' + extra + '''e.*,r.commercial,r.signed_on,r.date,r.supplier_name,r.energy_type,
        r.montant::numeric AS ca,COALESCE(cl.name,r.dossier) AS client_name,
        COALESCE(c.partner,r.revenue_source) AS partner,c.reference,c.starts_on,c.ends_on,
        c.billing_on,date_trunc('month',c.payable_on)::date AS payable_on,c.comments,u.username AS beneficiary
        FROM finance_entries e JOIN revenus r ON r.id=e.revenue_id
        JOIN users u ON u.id=e.user_id LEFT JOIN crm_clients cl ON cl.id=r.client_id
        LEFT JOIN finance_contracts c ON c.revenue_id=r.id WHERE ''' + ' AND '.join(where) + ' ORDER BY r.date,e.id', params)
    rows = [dict(r) for r in cur.fetchall()]
    if not rows:
        return []
    ids = [r['id'] for r in rows]
    cur.execute('''SELECT l.entry_id, sum(l.amount) AS billed,
        sum(CASE WHEN i.total=0 THEN 0 ELSE l.amount*COALESCE(p.paid,0)/i.total END) AS received,
        sum(l.amount) FILTER (WHERE i.status='issued' AND l.category='team') AS issued_team,
        bool_or(i.status='draft') AS draft
        FROM finance_invoice_lines l JOIN finance_invoices i ON i.id=l.invoice_id
        LEFT JOIN (SELECT invoice_id,sum(amount) paid FROM finance_payments GROUP BY invoice_id) p ON p.invoice_id=i.id
        WHERE l.entry_id=ANY(%s) AND i.status<>'cancelled' GROUP BY l.entry_id''', (ids,))
    invoiced = {r['entry_id']: dict(r) for r in cur.fetchall()}
    cur.execute('''SELECT entry_id,kind,status,sum(amount) amount FROM finance_adjustments
        WHERE entry_id=ANY(%s) GROUP BY entry_id,kind,status''', (ids,))
    adjustments = defaultdict(lambda: defaultdict(Decimal))
    for a in cur.fetchall():
        if a['status'] in ('confirmed', 'refunded', 'regularized'):
            adjustments[a['entry_id']][a['kind']] += a['amount']
        elif a['status'] == 'disputed' and a['kind'] == 'clawback':
            adjustments[a['entry_id']]['disputed'] += a['amount']
    for row in rows:
        bill, due = schedule(row['signed_on'], settings)
        row['billing_on'], row['payable_on'] = row['billing_on'] or bill, row['payable_on'] or due
        adj = adjustments[row['id']]
        row.update(clawback=adj['clawback'], disputed=adj['disputed'], regularization=adj['regularization'])
        inv = invoiced.get(row['id'], {})
        legacy = row['legacy_status']
        billed = money(inv.get('billed', row['amount'] if legacy in ('invoiced', 'paid') else 0))
        row['billed'] = billed
        received = money(inv.get('received', row['amount'] if legacy == 'paid' else 0))
        exempt = personal_sale(row['commercial'])
        row['admin_exempt'] = exempt and row['category'] == 'team'
        if row['admin_exempt'] and legacy not in ('invoiced','paid'):
            # Preserve the issued principal (including deposits), never the unbilled 10%.
            row['amount'] = money(inv.get('issued_team') or 0)
        if exempt and user['role'] == 'admin':
            row['team_amount'] = Decimal('0.00')
        net = row['amount'] - row['clawback'] + row['regularization']
        row.update(received=received, remaining=net-received, to_invoice=max(Decimal(0), net-billed))
        if row['admin_exempt']:
            row['to_invoice'] = Decimal('0.00')
        row['invoice_status'] = 'draft' if inv.get('draft') else 'invoiced' if billed else 'to_invoice'
        row['payment_status'] = 'paid' if row['remaining'] <= 0 else 'partial' if received else 'pending'
        if row['remaining'] > 0 and due and row['payable_on'] < date.today():
            row['payment_status'] = 'late'
        if row['admin_exempt'] and not billed and not inv.get('draft'):
            row['invoice_status'] = row['payment_status'] = 'exempt'
        row['category_label'] = CATEGORIES[row['category']]
    return [r for r in rows if all(not args.get(k) or args[k] == r[k] for k in ('invoice_status','payment_status'))
            and (args.get('pending_billing')!='1' or r['to_invoice']>0)]


def register_finance(crm):
    crm.app.add_template_filter(finance_date, 'finance_date')
    crm.app.add_template_global(personal_sale, 'personal_sale')
    bp = Blueprint('finance', __name__, url_prefix='/finance')

    def guarded(admin=False):
        def decorate(fn):
            @wraps(fn)
            @crm.login_required
            def wrapped(*args, **kwargs):
                user = session['user']
                if user.get('role') not in ('admin','commercial') or (admin and user['role'] != 'admin'):
                    abort(403)
                conn = crm.get_db()
                with conn.cursor() as cur:
                    if user['role'] == 'admin':
                        cur.execute("SELECT 1 FROM users WHERE id=%s AND role='admin'", (user['id'],))
                        if not cur.fetchone():
                            abort(403)
                    cur.execute("SELECT to_regclass('finance_settings') AS ready")
                    if not cur.fetchone()['ready']:
                        return render_template('finance_setup.html'), 503
                    cur.execute("SELECT set_config('crm.actor',%s,true)", (str(user['id']) + ':' + user['username'],))
                try:
                    return fn(*args, **kwargs)
                except ValueError as error:
                    conn.rollback()
                    flash(str(error), 'danger')
                    return redirect(url_for('finance.home')) if request.method == 'POST' else (str(error), 400)
            return wrapped
        return decorate

    def owned(cur, table, record_id):
        # table is a code-owned constant, never request input.
        cur.execute(f'SELECT * FROM {table} WHERE id=%s FOR UPDATE', (record_id,))
        row = cur.fetchone()
        if not row:
            abort(404)
        if session['user']['role'] != 'admin' and row['user_id'] != session['user']['id']:
            abort(403)
        if table == 'finance_entries' and row['category'] == 'team':
            cur.execute('SELECT commercial FROM revenus WHERE id=%s', (row['revenue_id'],))
            if personal_sale(cur.fetchone()['commercial']):
                raise ValueError('Aucune commission admin sur les dossiers personnels admin ou Julien.')
        if table == 'finance_invoices' and row['issuer'].get('accise_private'):
            g.accise_invoice = True
            if session['user']['role'] != 'admin' or not crm.app.config.get('ACCISE_ENABLED'):
                abort(403)
        return dict(row)

    @bp.route('/facturation')
    @guarded(admin=True)
    def billing():
        from finance_billing import prepare, export_pdf
        with crm.get_db().cursor() as cur:
            sheet, choices, years = prepare(cur, session['user'], request.args, load_rows)
        if request.args.get('format') == 'pdf':
            if request.args.get('version') and request.args['version'] != sheet['version']:
                return 'Les commissions ont changé. Actualisez le relevé avant de l’exporter.', 409
            response = send_file(export_pdf(sheet), as_attachment=True, mimetype='application/pdf',
                                 download_name=f"facturation-{sheet['month']:%Y-%m}-{sheet['uid'] or 'equipe'}.pdf")
        else:
            response = crm.app.make_response(render_template('finance_billing.html', sheet=sheet,
                                                            choices=choices, years=years))
        response.headers['Cache-Control'] = 'private, no-store'
        return response

    @bp.route('/')
    @guarded()
    def home():
        if request.args.get('view') == 'billing':
            return billing()
        with crm.get_db().cursor() as cur:
            cur.execute('SELECT * FROM finance_settings WHERE id=1')
            settings = dict(cur.fetchone())
            rows = load_rows(cur, session['user'], request.args, settings)
            beneficiaries=[]
            if session['user']['role']=='admin':
                cur.execute("SELECT id,username,role FROM users WHERE role IN ('admin','commercial') ORDER BY role,username")
                beneficiaries=[dict(r) for r in cur.fetchall()]
            where, params = ('', ()) if session['user']['role'] == 'admin' else ('WHERE i.user_id=%s', (session['user']['id'],))
            first,last=period(request.args)
            where += (' AND ' if where else 'WHERE ')+'i.issued_on BETWEEN %s AND %s'
            where += " AND (i.issuer->>'accise_private') IS DISTINCT FROM 'true'"
            params=(*params,first,last)
            if session['user']['role']=='admin' and request.args.get('beneficiary'):
                where+=' AND i.user_id=%s'
                params=(*params,int(request.args['beneficiary']))
            cur.execute('''SELECT i.*,u.username,COALESCE(p.paid,0) paid FROM finance_invoices i
                JOIN users u ON u.id=i.user_id LEFT JOIN
                (SELECT invoice_id,sum(amount) paid FROM finance_payments GROUP BY invoice_id) p ON p.invoice_id=i.id
                ''' + where + ' ORDER BY i.id DESC', params)
            invoices = [dict(r) for r in cur.fetchall()]
            cur.execute('''SELECT a.*,r.dossier,r.commercial,r.supplier_name,r.signed_on,e.amount initial,
                COALESCE(c.partner,r.revenue_source) partner FROM finance_adjustments a
                JOIN finance_entries e ON e.id=a.entry_id JOIN revenus r ON r.id=e.revenue_id
                LEFT JOIN finance_contracts c ON c.revenue_id=r.id
                WHERE a.entry_id=ANY(%s) ORDER BY a.effective_on,a.id''',([r['id'] for r in rows],))
            adjustments=[dict(r) for r in cur.fetchall()]
            cur.execute('SELECT count(*) n FROM revenus r WHERE NOT EXISTS (SELECT 1 FROM finance_entries e WHERE e.revenue_id=r.id AND e.category=\'clients\')')
            missing = cur.fetchone()['n'] if session['user']['role'] == 'admin' else 0
        for inv in invoices:
            inv['label'] = invoice_state(inv, inv['paid'])
            inv['balance'] = inv['total'] - inv['paid']
        months = defaultdict(list)
        for row in rows:
            months[str(row['payable_on'])[:7] if row['payable_on'] else 'Non daté'].append(row)
        filters=dict(request.args)
        filters.setdefault('year',str(date.today().year))
        billing_filters={k:v for k,v in filters.items() if k!='view'}
        billing_filters['basis']=date_basis(filters)
        billing_filters.update(pending_billing='1',document='billing',
            beneficiary=(request.args.get('beneficiary') or str(session['user']['id'])) if session['user']['role']=='admin' else str(session['user']['id']))
        export_filters=dict(filters)
        if filters.get('pending_billing')=='1':
            export_filters['document']='billing'
        else:
            export_filters.pop('document',None)
        active_filters=[label for key,label in [('start','Date de début'),('end','Date de fin'),('supplier','Fournisseur'),
            ('partner','Partenaire'),('commercial','Commercial du dossier'),('category','Rémunération'),
            ('energy','Énergie'),('invoice_status','Facturation'),('payment_status','Paiement')]
            if request.args.get(key)]
        selected_person=next((p['username'] for p in beneficiaries if str(p['id'])==request.args.get('beneficiary')), 'Toute l’équipe')
        if session['user']['role']!='admin':
            selected_person='Mes commissions'
        sellers=[p['username'] for p in beneficiaries if p['role']=='commercial'] if not (
            active_filters or filters.get('beneficiary') or filters.get('view')=='mine') else []
        overview=monthly_overview(rows,first,last,date_basis(filters),sellers)
        payees = {r['beneficiary']: r['user_id'] for r in rows if r['to_invoice'] > 0}
        billing_links = {name: url_for('finance.home', **dict(billing_filters, beneficiary=uid))
                         for name, uid in payees.items()}
        for item in overview['months']:
            args=dict(filters,year=item['year'],month=item['month'],basis=date_basis(filters))
            args.pop('start',None)
            args.pop('end',None)
            if filters.get('start') and (item['year'],item['month'])==(first.year,first.month):
                args['start']=first.isoformat()
            if filters.get('end') and (item['year'],item['month'])==(last.year,last.month):
                args['end']=last.isoformat()
            item['url']=url_for('finance.home',**args)
        return render_template('finance.html', rows=rows, totals=summarize(rows), invoices=invoices,
            overview=overview, billing_links=billing_links, months=[(m,summarize(items)) for m,items in sorted(months.items())],
            year=date.today().year, categories=CATEGORIES, statuses=ADJUSTMENTS, missing=missing,
            beneficiaries=beneficiaries, adjustments=adjustments,
            overview_url=url_for('finance.home',**{k:v for k,v in filters.items() if k not in ('pending_billing','document','beneficiary')}),
            billing_url=url_for('finance.home',**billing_filters),
            export_pdf=url_for('finance.export',fmt='pdf',**export_filters),
            export_excel=url_for('finance.export',fmt='xlsx',**export_filters),
            active_filters=active_filters,selected_person=selected_person,first=first,last=last,today=date.today(),
            selected_basis=date_basis(filters))

    @bp.route('/sync', methods=['POST'])
    @guarded(admin=True)
    def sync():
        with crm.get_db().cursor() as cur:
            sync_entries(cur)
        crm.get_db().commit()
        flash('Commissions intégrées sans modification des montants historiques.', 'success')
        return redirect(url_for('finance.home'))

    @bp.route('/entries/<int:entry_id>', methods=['POST'])
    @guarded(admin=True)
    def edit_entry(entry_id):
        conn = crm.get_db()
        with conn.cursor() as cur:
            row = owned(cur, 'finance_entries', entry_id)
            cur.execute('SELECT 1 FROM finance_invoice_lines WHERE entry_id=%s', (entry_id,))
            if cur.fetchone():
                raise ValueError('Commission liée à une facture : utilisez une régularisation ou un avoir.')
            amount = money(request.form['amount'])
            if amount < 0:
                raise ValueError('La commission ne peut pas être négative.')
            column='commission_amount_override' if row['category']=='clients' else 'admin_amount_override'
            cur.execute(f'UPDATE revenus SET {column}=%s WHERE id=%s',(amount,row['revenue_id']))
            fields = ('partner','reference','starts_on','ends_on','billing_on','payable_on','comments')
            values = [request.form.get(f) or None for f in fields]
            if values[5]:
                values[5] = payment_month(values[5])
            for idx in (2,3,4):
                values[idx] = date.fromisoformat(values[idx]) if values[idx] else None
            if values[2] and values[3] and values[3]<values[2]:
                raise ValueError('La fin du contrat précède son début.')
            cur.execute('''INSERT INTO finance_contracts(revenue_id,partner,reference,starts_on,ends_on,billing_on,payable_on,comments)
                VALUES(%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(revenue_id) DO UPDATE SET
                partner=excluded.partner,reference=excluded.reference,starts_on=excluded.starts_on,ends_on=excluded.ends_on,
                billing_on=excluded.billing_on,payable_on=excluded.payable_on,comments=excluded.comments''', [row['revenue_id'],*values])
        conn.commit()
        flash('Correction historisée.', 'success')
        return redirect(url_for('finance.home'))

    @bp.route('/adjustments', methods=['POST'])
    @guarded(admin=True)
    def adjustment():
        conn = crm.get_db()
        with conn.cursor() as cur:
            row = owned(cur, 'finance_entries', int(request.form['entry_id']))
            amount = positive(request.form['amount'])
            kind, status = request.form.get('kind'), request.form.get('status')
            if kind not in ('clawback','regularization') or status not in ADJUSTMENTS:
                raise ValueError('Type ou statut invalide.')
            reason = request.form.get('reason','').strip()
            if not reason:
                raise ValueError('Le motif est obligatoire.')
            if kind == 'clawback' and status != 'cancelled':
                cur.execute("SELECT COALESCE(sum(amount),0) total FROM finance_adjustments WHERE entry_id=%s AND kind='clawback' AND status<>'cancelled'", (row['id'],))
                if cur.fetchone()['total'] + amount > row['amount']:
                    raise ValueError('Les décommissions dépassent la commission initiale.')
            cur.execute('''INSERT INTO finance_adjustments(entry_id,kind,amount,status,effective_on,reason,evidence_key,comments)
                VALUES(%s,%s,%s,%s,%s,%s,%s,%s)''', (row['id'],kind,amount,status,date.fromisoformat(request.form['effective_on']),
                reason,request.form.get('evidence_key'),request.form.get('comments')))
        conn.commit()
        return redirect(url_for('finance.home', _anchor='decommissions'))

    @bp.route('/adjustments')
    @guarded()
    def adjustments():
        with crm.get_db().cursor() as cur:
            where, params = ('', ()) if session['user']['role']=='admin' else ("WHERE e.user_id=%s AND e.category='clients'", (session['user']['id'],))
            cur.execute('''SELECT a.*,r.dossier,r.commercial,r.supplier_name,r.signed_on,e.amount initial,
                COALESCE(c.partner,r.revenue_source) partner FROM finance_adjustments a
                JOIN finance_entries e ON e.id=a.entry_id JOIN revenus r ON r.id=e.revenue_id
                LEFT JOIN finance_contracts c ON c.revenue_id=r.id ''' + where + ' ORDER BY a.effective_on,a.id',params)
            rows = cur.fetchall()
        return render_template('finance_adjustments.html', rows=rows, statuses=ADJUSTMENTS)

    @bp.route('/adjustments/<int:adjustment_id>', methods=['POST'])
    @guarded(admin=True)
    def update_adjustment(adjustment_id):
        conn = crm.get_db()
        with conn.cursor() as cur:
            cur.execute('SELECT * FROM finance_adjustments WHERE id=%s FOR UPDATE', (adjustment_id,))
            row = cur.fetchone()
            if not row:
                abort(404)
            if row['invoice_id']:
                raise ValueError('Écriture facturée : corrigez par avoir et régularisation.')
            status = request.form.get('status')
            if status not in ADJUSTMENTS:
                raise ValueError('Statut invalide.')
            if row['status']=='cancelled' and status!='cancelled':
                raise ValueError('Créez une nouvelle écriture pour rétablir une décommission annulée.')
            cur.execute('UPDATE finance_adjustments SET status=%s WHERE id=%s', (status,adjustment_id))
        conn.commit()
        return redirect(url_for('finance.home', _anchor='decommissions'))

    @bp.route('/settings', methods=['GET','POST'])
    @guarded()
    def settings():
        conn = crm.get_db()
        user = session['user']
        uid = int(request.values.get('user_id') or user['id']) if user['role']=='admin' else user['id']
        fields = ('name','company','legal_form','address','postal_code','city','siren','siret','vat_number',
                  'vat_regime','vat_rate','email','phone','iban','bic','logo_key','legal_notes')
        with conn.cursor() as cur:
            if request.method == 'POST':
                details = {f:request.form.get(f,'').strip() for f in fields}
                rate = money(details['vat_rate'] or '0')
                if not 0<=rate<=100:
                    raise ValueError('Taux de TVA invalide.')
                details['vat_rate'] = str(rate)
                prefix = request.form.get('prefix','F').strip()
                if not prefix or len(prefix)>30:
                    raise ValueError('Préfixe de facture invalide.')
                cur.execute('''INSERT INTO finance_profiles(user_id,details,prefix) VALUES(%s,%s,%s)
                    ON CONFLICT(user_id) DO UPDATE SET details=excluded.details,prefix=excluded.prefix''',(uid,encoded(details),prefix))
                if user['role']=='admin':
                    billing, payment = (int(request.form.get(f, default)) for f,default in [('billing_offset',1),('payment_offset',2)])
                    if not 0<=billing<=payment<=24:
                        raise ValueError('Échéancier invalide : facturation avant paiement.')
                    recipient = {f:request.form.get('recipient_'+f,'').strip() for f in ('company','address','postal_code','city','siret','vat_number')}
                    cur.execute('UPDATE finance_settings SET billing_offset=%s,payment_offset=%s,payment_day=1,recipient=%s WHERE id=1',
                                (billing,payment,encoded(recipient)))
                conn.commit()
                flash('Paramètres enregistrés. Les factures existantes conservent leurs coordonnées.', 'success')
            cur.execute('SELECT * FROM finance_profiles WHERE user_id=%s',(uid,))
            profile = cur.fetchone() or {'details':{},'prefix':'F'}
            cur.execute('SELECT * FROM finance_settings WHERE id=1')
            config = cur.fetchone()
            cur.execute("SELECT id,username FROM users WHERE role IN ('admin','commercial') ORDER BY username")
            users = cur.fetchall() if user['role']=='admin' else []
        return render_template('finance_settings.html',profile=profile,config=config,users=users,uid=uid,fields=fields)

    @bp.route('/invoices', methods=['POST'])
    @guarded()
    def create_invoice():
        conn = crm.get_db()
        ids = sorted(set(int(v) for v in request.form.getlist('entry_id')))
        if not ids:
            raise ValueError('Sélectionnez au moins une commission.')
        kind = request.form.get('kind','standard')
        if kind not in ('standard','deposit','balance'):
            raise ValueError('Type de facture invalide.')
        issued = date.fromisoformat(request.form['issued_on'])
        due = payment_month(request.form['due_on'])
        if due < issued:
            raise ValueError('Échéance antérieure à la facture.')
        with conn.cursor() as cur:
            entries = [owned(cur,'finance_entries',i) for i in ids]
            uid = entries[0]['user_id']
            if any(e['user_id']!=uid for e in entries):
                raise ValueError('Une facture ne peut avoir qu’un seul émetteur.')
            cur.execute('SELECT * FROM finance_profiles WHERE user_id=%s FOR UPDATE',(uid,))
            profile = cur.fetchone()
            cur.execute('SELECT recipient FROM finance_settings WHERE id=1')
            recipient = cur.fetchone()['recipient']
            if not profile:
                raise ValueError('Renseignez le profil de facturation de cet émetteur.')
            details = profile['details']
            if not all(details.get(f) for f in ('company','address','siret','vat_regime','legal_notes')) or not all(recipient.get(f) for f in ('company','address')):
                raise ValueError('Complétez les coordonnées, le régime fiscal et les mentions légales avant de facturer.')
            lines, adjust_ids = [], []
            for entry in entries:
                if entry['legacy_status'] in ('paid','invoiced'):
                    raise ValueError('Commission déjà facturée dans l’historique ; rapprochement nécessaire.')
                cur.execute('''SELECT l.amount,i.kind,i.status FROM finance_invoice_lines l
                    JOIN finance_invoices i ON i.id=l.invoice_id WHERE l.entry_id=%s AND i.status<>'cancelled' ''',(entry['id'],))
                previous = list(cur.fetchall())
                if any(p['kind'] in ('standard','balance') or p['status']=='draft' for p in previous):
                    raise ValueError('Commission déjà facturée ou réservée dans un brouillon.')
                billed = sum((p['amount'] for p in previous),Decimal(0))
                remaining = entry['amount'] - billed
                if kind=='standard' and billed:
                    raise ValueError('Des acomptes existent : choisissez une facture de solde.')
                amount = positive(request.form.get('deposit_amount')) if kind=='deposit' else remaining
                if kind=='deposit' and len(entries)!=1:
                    raise ValueError('Sélectionnez une seule commission pour un acompte.')
                if amount<=0 or amount>remaining:
                    raise ValueError('Montant supérieur au solde ou commission entièrement facturée.')
                cur.execute('''SELECT r.dossier,r.signed_on,r.supplier_name,r.montant::numeric ca,
                    COALESCE(c.partner,r.revenue_source) partner FROM revenus r LEFT JOIN finance_contracts c ON c.revenue_id=r.id WHERE r.id=%s''',(entry['revenue_id'],))
                snapshot = dict(cur.fetchone())
                if not snapshot['signed_on']:
                    raise ValueError('Complétez la date de signature avant facturation.')
                label = CATEGORIES[entry['category']] + ' — ' + (snapshot['dossier'] or 'Dossier')
                if billed:
                    label += f' (commission {entry["amount"]} €, acomptes facturés déduits {billed} €)'
                lines.append((entry['id'],label,entry['category'],amount,snapshot))
                if kind!='deposit':
                    cur.execute("SELECT * FROM finance_adjustments WHERE entry_id=%s AND invoice_id IS NULL AND status IN ('confirmed','refunded','regularized') FOR UPDATE",(entry['id'],))
                    for a in cur.fetchall():
                        lines.append((entry['id'],a['reason'],a['kind'],-a['amount'] if a['kind']=='clawback' else a['amount'],{}))
                        adjust_ids.append(a['id'])
            net = sum((line[3] for line in lines),Decimal(0))
            if net < 0:
                raise ValueError('Le solde est négatif : établissez un avoir sur la facture initiale.')
            rate = money(details.get('vat_rate') or 0)
            tax = money(net*rate/100)
            cur.execute('''INSERT INTO finance_invoices(user_id,kind,issued_on,due_on,period,issuer,recipient,vat_rate,net,tax,total)
                VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id''',
                (uid,kind,issued,due,request.form.get('period') or str(issued)[:7],encoded(details),encoded(recipient),rate,net,tax,net+tax))
            iid = cur.fetchone()['id']
            for entry_id,label,category,amount,snapshot in lines:
                cur.execute('''INSERT INTO finance_invoice_lines(invoice_id,entry_id,label,category,amount,snapshot)
                    VALUES(%s,%s,%s,%s,%s,%s)''',(iid,entry_id,label,category,amount,encoded(snapshot)))
            if adjust_ids:
                cur.execute('UPDATE finance_adjustments SET invoice_id=%s WHERE id=ANY(%s)',(iid,adjust_ids))
        conn.commit()
        return redirect(url_for('finance.invoice',invoice_id=iid))

    @bp.route('/invoices/<int:invoice_id>')
    @guarded()
    def invoice(invoice_id):
        with crm.get_db().cursor() as cur:
            inv = owned(cur,'finance_invoices',invoice_id)
            cur.execute('SELECT * FROM finance_invoice_lines WHERE invoice_id=%s ORDER BY id',(invoice_id,))
            lines = [dict(r) for r in cur.fetchall()]
            cur.execute('SELECT * FROM finance_payments WHERE invoice_id=%s ORDER BY paid_on,id',(invoice_id,))
            payments = cur.fetchall()
        if request.args.get('format')=='pdf':
            from finance_exports import invoice_pdf
            response = send_file(invoice_pdf(inv,lines),mimetype='application/pdf',as_attachment=True,
                                 download_name=f'facture-{invoice_id}.pdf')
            response.headers['Cache-Control']='private, no-store'
            return response
        return render_template('finance_invoice.html',invoice=inv,lines=lines,payments=payments,
            paid=sum((p['amount'] for p in payments),Decimal(0)))

    @bp.route('/invoices/<int:invoice_id>/issue',methods=['POST'])
    @guarded()
    def issue(invoice_id):
        conn = crm.get_db()
        with conn.cursor() as cur:
            inv = owned(cur,'finance_invoices',invoice_id)
            if inv['status']!='draft':
                raise ValueError('Cette facture a déjà été émise ou annulée.')
            if inv['issuer'].get('accise_private') and inv['kind']!='credit':
                from accise.operations import verify_draft
                verify_draft(cur,invoice_id)
            if inv['kind'] != 'credit':
                cur.execute('''SELECT r.commercial FROM finance_invoice_lines l
                    JOIN finance_entries e ON e.id=l.entry_id JOIN revenus r ON r.id=e.revenue_id
                    WHERE l.invoice_id=%s AND e.category='team' ''',(invoice_id,))
                if any(personal_sale(r['commercial']) for r in cur.fetchall()):
                    raise ValueError('Ce brouillon contient une commission admin annulée. Recréez-le sans cette ligne.')
            cur.execute('SELECT * FROM finance_profiles WHERE user_id=%s FOR UPDATE',(inv['user_id'],))
            profile = cur.fetchone()
            if inv['issued_on']>date.today() or (profile['last_issued'] and inv['issued_on']<profile['last_issued']):
                raise ValueError('La date doit respecter la chronologie et ne pas être future.')
            number = f'{profile["prefix"]}-{profile["next_number"]:06d}'
            cur.execute("UPDATE finance_invoices SET number=%s,status='issued' WHERE id=%s",(number,invoice_id))
            cur.execute('UPDATE finance_profiles SET next_number=next_number+1,last_issued=%s WHERE user_id=%s',(inv['issued_on'],inv['user_id']))
        conn.commit()
        return redirect(url_for('finance.invoice',invoice_id=invoice_id))

    @bp.route('/invoices/<int:invoice_id>/cancel',methods=['POST'])
    @guarded()
    def cancel(invoice_id):
        conn = crm.get_db()
        with conn.cursor() as cur:
            inv = owned(cur,'finance_invoices',invoice_id)
            if inv['status']!='draft':
                raise ValueError('Une facture émise se corrige par avoir.')
            cur.execute("UPDATE finance_invoices SET status='cancelled' WHERE id=%s",(invoice_id,))
            cur.execute('UPDATE finance_adjustments SET invoice_id=NULL WHERE invoice_id=%s',(invoice_id,))
        conn.commit()
        return redirect(url_for('finance.home'))

    @bp.route('/invoices/<int:invoice_id>/payments',methods=['POST'])
    @guarded(admin=True)
    def payment(invoice_id):
        conn = crm.get_db()
        with conn.cursor() as cur:
            inv = owned(cur,'finance_invoices',invoice_id)
            if inv['status']!='issued':
                raise ValueError('La facture doit être émise.')
            amount = positive(request.form['amount']) * (-1 if inv['kind']=='credit' else 1)
            paid_on = date.fromisoformat(request.form['paid_on'])
            reference = request.form.get('reference','').strip()
            if not reference or not inv['issued_on']<=paid_on<=date.today():
                raise ValueError('Référence obligatoire et date comprise entre émission et aujourd’hui.')
            cur.execute('SELECT COALESCE(sum(amount),0) paid FROM finance_payments WHERE invoice_id=%s',(invoice_id,))
            if abs(cur.fetchone()['paid']+amount)>abs(inv['total']):
                raise ValueError('Le paiement dépasse le solde de la facture.')
            cur.execute('SELECT 1 FROM finance_payments WHERE invoice_id=%s AND reference=%s',(invoice_id,reference))
            if cur.fetchone():
                raise ValueError('Ce règlement est déjà enregistré.')
            cur.execute('INSERT INTO finance_payments(invoice_id,amount,paid_on,reference) VALUES(%s,%s,%s,%s)',(invoice_id,amount,paid_on,reference))
        conn.commit()
        return redirect(url_for('finance.invoice',invoice_id=invoice_id))

    @bp.route('/invoices/<int:invoice_id>/credit',methods=['POST'])
    @guarded()
    def credit(invoice_id):
        conn = crm.get_db()
        with conn.cursor() as cur:
            inv = owned(cur,'finance_invoices',invoice_id)
            if inv['status']!='issued' or inv['kind']=='credit':
                raise ValueError('Sélectionnez une facture émise.')
            cur.execute("SELECT 1 FROM finance_invoices WHERE original_id=%s AND status<>'cancelled'",(invoice_id,))
            if cur.fetchone():
                raise ValueError('Un avoir existe déjà pour cette facture.')
            cur.execute('''INSERT INTO finance_invoices(user_id,kind,original_id,issued_on,due_on,period,issuer,recipient,vat_rate,net,tax,total)
                VALUES(%s,'credit',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id''',
                (inv['user_id'],invoice_id,date.today(),date.today(),inv['period'],encoded(inv['issuer']),encoded(inv['recipient']),
                 inv['vat_rate'],-inv['net'],-inv['tax'],-inv['total']))
            iid = cur.fetchone()['id']
            cur.execute('''INSERT INTO finance_invoice_lines(invoice_id,entry_id,label,category,amount,snapshot)
                SELECT %s,entry_id,%s||label,category,-amount,snapshot FROM finance_invoice_lines WHERE invoice_id=%s''',
                (iid,'Avoir sur '+inv['number']+' — ',invoice_id))
        conn.commit()
        return redirect(url_for('finance.invoice',invoice_id=iid))

    @bp.route('/export/<fmt>')
    @guarded()
    def export(fmt):
        if fmt not in ('pdf','xlsx'):
            abort(404)
        billing = request.args.get('document') == 'billing'
        if request.args.get('document','') not in ('','billing'):
            abort(400)
        admin = session['user']['role'] == 'admin'
        with crm.get_db().cursor() as cur:
            if not admin:
                cur.execute("SELECT 1 FROM users WHERE id=%s AND role='commercial'", (session['user']['id'],))
                if not cur.fetchone():
                    abort(403)
            cur.execute('SELECT * FROM finance_settings WHERE id=1')
            rows = load_rows(cur,session['user'],request.args,dict(cur.fetchone()))
        from finance_exports import report, billing_report
        if billing:
            stream = billing_report(rows,fmt,dict(request.args),global_team=admin and request.args.get('view') != 'mine' and not any(
                request.args.get(key) for key in ('beneficiary','commercial','category')))
            filename = 'appel-facturation'
        else:
            stream = report(rows,fmt,dict(request.args),admin=admin)
            first,last = period(request.args)
            filename = f'aleo-ca-{first:%Y%m%d}-{last:%Y%m%d}' if fmt=='pdf' else 'synergy-finances'
        response = send_file(stream,as_attachment=True,download_name=filename+'.'+fmt,
            mimetype='application/pdf' if fmt=='pdf' else 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
        response.headers['Cache-Control']='private, no-store'
        return response

    @bp.route('/audit')
    @guarded(admin=True)
    def audit():
        with crm.get_db().cursor() as cur:
            cur.execute('SELECT * FROM finance_audit ORDER BY id DESC LIMIT 500')
            rows = cur.fetchall()
        return render_template('finance_audit.html',rows=rows)

    @bp.route('/merge',methods=['POST'])
    @guarded(admin=True)
    def merge():
        from finance_merge import merge_accounts
        conn=crm.get_db()
        with conn.cursor() as cur:
            merge_accounts(cur,int(request.form['source_id']),session['user']['id'])
        conn.commit()
        flash('Comptes fusionnés. Les identifiants admin et l’historique sont conservés ; l’ancien accès est désactivé.', 'success')
        return redirect(url_for('finance.home'))

    crm.app.register_blueprint(bp)
