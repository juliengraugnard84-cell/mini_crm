"""Synergy Accise is registered on the existing CRM app; disabled by default."""
from collections import Counter
from datetime import date
from decimal import Decimal
from functools import wraps
import os

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from psycopg2.errors import UniqueViolation

from . import database as db
from .domain import (STATUSES, PROFILE, SECTIONS, PIECES, number, day, text,
                     urgency, case_values, section_values, identifier)


def french(value):
    if value is None or value == '':
        return '—'
    if isinstance(value, date):
        return value.strftime('%d/%m/%Y')
    if isinstance(value, Decimal):
        return format(value, ',f').rstrip('0').rstrip('.').replace(',', ' ').replace('.', ',') if value.as_tuple().exponent < 0 else str(value)
    return str(value)


def enabled_by_environment():
    # Opt-in deployment for this CRM only. Explicit disable always wins.
    host = os.getenv('RENDER_EXTERNAL_HOSTNAME')
    default = '1' if host == 'mini-crm-6fed.onrender.com' else '0'
    return os.getenv('ACCISE_ENABLED',default).lower() in ('true','1')


def register_accise(crm):
    bp = Blueprint('accise', __name__, url_prefix='/admin/accise')
    crm.app.config.setdefault('ACCISE_ENABLED', enabled_by_environment())

    def is_admin():
        user = session.get('user') or {}
        if user.get('role') != 'admin' or not user.get('id'):
            return False
        if not hasattr(g, 'accise_admin'):
            with crm.get_db().cursor() as cur:
                cur.execute("SELECT 1 FROM users WHERE id=%s AND role='admin'", (user['id'],))
                g.accise_admin = cur.fetchone() is not None
        return g.accise_admin

    @crm.app.context_processor
    def accise_navigation():
        return dict(accise_visible=crm.app.config['ACCISE_ENABLED'] and is_admin())

    @bp.before_request
    def authorize():
        if not crm.app.config['ACCISE_ENABLED']:
            abort(404)
        if not is_admin():
            abort(403)
        if crm.app.config.get('SECRET_KEY') == 'dev_key' and not crm.app.testing:
            abort(503)
        with crm.get_db().cursor() as cur:
            cur.execute("""SELECT to_regclass('accise_dossiers'),to_regclass('accise_jobs'),
                           to_regclass('accise_controles'),to_regclass('accise_regles'),to_regclass('accise_etudes'),
                           to_regclass('accise_modeles'),to_regclass('accise_revisions_modeles'),
                           to_regclass('accise_declarations'),to_regclass('accise_ia_parametres'),
                           to_regclass('accise_couts_api'),to_regclass('accise_assistant'),
                           to_regclass('accise_operations')""")
            if not all(cur.fetchone()):
                return 'Synergy Accise nécessite la migration administrateur.', 503

    @crm.app.after_request
    def confidential(response):
        if request.blueprint != 'accise' and not getattr(g,'accise_invoice',False):
            return response
        response.headers['Cache-Control'] = 'private, no-store'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        return response

    @bp.context_processor
    def helpers():
        return dict(statuses=STATUSES, profile_fields=PROFILE, sections=SECTIONS, pieces=PIECES,
                    today=date.today(), fr=french)

    def transactional(view):
        @wraps(view)
        def run(*args, **kwargs):
            conn = crm.get_db()
            try:
                with conn.cursor() as cur:
                    result = view(cur, *args, **kwargs)
                if request.method == 'POST':
                    conn.commit()
                    if not isinstance(result, tuple) and request.form.get('action') not in ('hypothese','recherche'):
                        flash('Dossier enregistré.', 'success')
                return result
            except (ValueError, UniqueViolation) as exc:
                conn.rollback()
                message = 'Cet élément existe déjà dans le dossier.' if isinstance(exc, UniqueViolation) else str(exc)
                flash(message, 'danger')
                if view.__name__ == 'form':
                    return render_template('accise/form.html', values=request.form, case_id=kwargs.get('case_id')), 422
                if kwargs.get('case_id'):
                    return redirect(url_for('accise.detail', case_id=kwargs['case_id']))
                return redirect(url_for('accise.home'))
            except Exception:
                conn.rollback()
                raise
        return run

    @bp.route('/', methods=['GET','POST'])
    @transactional
    def home(cur):
        args = request.form if request.method=='POST' else request.args
        conditions, params = ['TRUE'], []
        for field, column in [('q','d.entreprise'), ('secteur','d.secteur')]:
            term = text(args.get(field))
            if not term:
                continue
            if field == 'q':
                conditions.append("""(d.entreprise ILIKE %s OR d.siren=%s OR EXISTS (
                  SELECT 1 FROM accise_etablissements e WHERE e.dossier_id=d.id AND e.siret=%s))""")
                params.extend(['%'+term+'%',term,term])
            else:
                conditions.append(column+' ILIKE %s')
                params.append('%'+term+'%')
        for field, clause in [('statut','d.statut=%s'),('ouverture','d.ouverture >= %s'),
                              ('limite','d.limite <= %s')]:
            if args.get(field):
                conditions.append(clause)
                params.append(args[field] if field=='statut' else day(args[field]))
        if args.get('annee'):
            year = number(args['annee'])
            if year > 9999:
                raise ValueError('Année invalide.')
            conditions.append('''EXISTS (SELECT 1 FROM accise_exercices x WHERE x.dossier_id=d.id
                                  AND x.debut <= %s AND x.fin >= %s)''')
            params.extend([date(year,12,31),date(year,1,1)])
        cur.execute("""SELECT d.id,d.entreprise,d.siren,d.ouverture,d.statut,d.limite,d.secteur,
                      (SELECT count(*) FROM accise_etablissements WHERE dossier_id=d.id) sites,
                      (SELECT count(*) FROM accise_compteurs WHERE dossier_id=d.id) compteurs,
                      (SELECT count(*) FROM accise_exercices WHERE dossier_id=d.id) exercices
                      FROM accise_dossiers d WHERE """ + ' AND '.join(conditions) +
                    " ORDER BY CASE WHEN statut <> 'clos' THEN limite END NULLS LAST, ouverture DESC,id DESC",params)
        rows = [dict(r) for r in cur.fetchall()]
        indicators = operations.dashboard(cur, rows, args)
        today = date.today()
        for row in rows:
            row['alerte'] = urgency(row['limite'],today) if row['statut'] != 'clos' else None
        monthly = Counter(r['ouverture'].strftime('%m/%Y') for r in rows)
        annual = Counter(r['ouverture'].year for r in rows)
        years = sorted(annual,reverse=True)
        return render_template('accise/home.html', rows=rows, counts=Counter(r['statut'] for r in rows),
                               urgent=sum(bool(r['alerte']) for r in rows), annual=annual, years=years,
                               indicators=indicators,metrics=operations.METRICS,stages=operations.STAGES,
                               ai_cost=totals(cur),fiscal_alerts=alerts(cur,today),monthly=monthly, peak=max(monthly.values(),default=1))

    @bp.route('/nouveau', methods=['GET','POST'])
    @bp.route('/<int:case_id>/modifier', methods=['GET','POST'])
    @transactional
    def form(cur, case_id=None):
        query = request.form if request.method=='POST' else request.args
        if request.method == 'POST' and (case_id or query.get('action')!='recherche'):
            data = case_values(request.form)
            if not case_id and not data['siren'] and request.form.get('siret'):
                data['siren'] = identifier(request.form['siret'],14)[:9]
            key = db.save_case(cur, session['user']['id'], request.form, data, case_id)
            return redirect(url_for('accise.detail',case_id=key))
        values = {'ouverture':date.today().isoformat()}
        matches = []
        if case_id:
            values = db.get_case(cur,case_id)
            values.update(values['profil'])
        elif request.args.get('client'):
            client = db.crm_client(cur,request.args['client'])
            digits = ''.join(c for c in client['siret'] or '' if c.isdigit())
            values.update(client_id=client['id'],entreprise=client['name'],siege=client['address'],
                          representant=client['gerant_nom'],telephone=client['phone'],email=client['email'],
                          siret=digits if len(digits)==14 else '',siren=digits[:9] if len(digits) in (9,14) else '')
        elif query.get('q'):
            term = text(query['q'])
            cur.execute("""SELECT id,name,siret FROM crm_clients WHERE name ILIKE %s OR
                       regexp_replace(siret,'[^0-9]','','g') LIKE %s ORDER BY name,id LIMIT 30""",
                        ('%'+term+'%', ''.join(term.split())+'%'))
            matches = cur.fetchall()
        return render_template('accise/form.html',values=values,matches=matches,case_id=case_id)

    @bp.get('/<int:case_id>')
    @transactional
    def detail(cur,case_id):
        case = db.get_case(cur,case_id)
        sections = {}
        for section in SECTIONS:
            order = 'debut DESC' if section in ('exercices','contrats') else 'id'
            cur.execute(f'SELECT * FROM accise_{section} WHERE dossier_id=%s ORDER BY {order}',(case_id,))
            sections[section] = [dict(row) for row in cur.fetchall()]
        cur.execute('''SELECT c.id,c.name,c.siret FROM accise_clients a JOIN crm_clients c ON c.id=a.client_id
                       WHERE dossier_id=%s ORDER BY c.name''',(case_id,))
        clients = cur.fetchall()
        cur.execute('''SELECT h.*,u.username FROM accise_historique h JOIN users u ON h.auteur=u.id
                       WHERE dossier_id=%s ORDER BY h.id DESC''',(case_id,))
        history = [dict(row) for row in cur.fetchall()]
        return render_template('accise/detail.html',case=case,records=sections,clients=clients,history=history,
                               alert=urgency(case['limite'],date.today()) if case['statut']!='clos' else None)

    @bp.post('/<int:case_id>/<section>')
    @transactional
    def change(cur,case_id,section):
        actor = session['user']['id']
        if section == 'clients':
            case = db.get_case(cur,case_id,request.form)
            key = db.link(cur,case,request.form.get('client_id'))
            db.audit(cur,case_id,actor,'Liaison CRM',None,dict(client_id=key),text(request.form.get('motif'),True))
        elif section in SECTIONS:
            db.save_section(cur,case_id,actor,section,request.form,section_values(section,request.form))
        else:
            abort(404)
        return redirect(url_for('accise.detail',case_id=case_id,_anchor=section))

    from .documents import register_documents
    register_documents(bp, crm)
    from .controls import register_controls
    register_controls(bp, crm, transactional)
    from .tax import register_fiscal, alerts
    register_fiscal(bp, crm, transactional)
    from .forms import register_forms
    register_forms(bp,crm,transactional)
    from .ai_provider import totals
    from .ai_routes import register_ai
    register_ai(bp,crm)
    from . import operations
    operations.register_operations(bp,crm,transactional)
    crm.app.register_blueprint(bp)
