"""Admin-only routes registered under the guarded Accise blueprint."""
from flask import abort, flash, redirect, render_template, request, session, url_for
from itsdangerous import URLSafeTimedSerializer

from . import database as db
from .analysis import BOOKS, ENERGY, INVOICE, LEDGER, ACCOUNTS, extract, normalize
from .domain import number, text
from .reconcile import reconcile

ENGINE = 'lecture-1'


def perimeter(cur, case_id):
    cur.execute("""SELECT c.*, e.nom AS site,e.siret FROM accise_compteurs c
        JOIN accise_etablissements e ON e.id=c.etablissement_id
        WHERE c.dossier_id=%s ORDER BY c.reference""",(case_id,))
    meters = [dict(x) for x in cur.fetchall()]
    cur.execute('SELECT * FROM accise_exercices WHERE dossier_id=%s ORDER BY debut',(case_id,))
    return meters, [dict(x) for x in cur.fetchall()]


def context(case, values, meters, years):
    result = {k:case[k] for k in ('entreprise','siren')}
    for name, rows in [('compteur',meters),('exercice',years)]:
        row = next((x for x in rows if x['id']==values.get(name)),None)
        if row:
            result[name] = {k:str(row[k]) for k in ('id','debut','fin','reference','siret') if k in row}
    return result


def read_form(form, fields, doc, meters, years, pages):
    status = form.get('statut')
    if status not in ('valide','brouillon','ecarte'):
        abort(400)
    values = {}
    locations = {}
    for key,label in fields.items():
        try:
            values[key] = normalize(key,text(form.get(key)))
        except ValueError:
            raise ValueError('Valeur invalide · '+label) from None
        if values[key]:
            page = number(form.get('page_'+key))
            if page not in pages:
                raise ValueError('Page source introuvable · '+label)
            locations[key] = page
    values['pages'] = locations
    accounting = fields is LEDGER
    name, options = ('exercice',years) if accounting else ('compteur',meters)
    if form.get(name):
        values[name] = number(form[name])
        selected = next((x for x in options if x['id']==values[name]),None)
        if not selected:
            abort(404)
    if accounting:
        values['exclus'] = [k for k in ACCOUNTS if k in form.getlist('exclus')]
    if status=='valide':
        if not doc['verifie'] or not form.get('confirmation'):
            raise ValueError('Confirmez le classement de la pièce puis la vérification des sources.')
        if not values.get(name) or not values['debut'] or not values['fin'] or values['fin']<values['debut']:
            raise ValueError('Vérifiez le rattachement et les dates de la période.')
        if accounting:
            if any(values[k]!=str(selected[k]) for k in ('debut','fin')):
                raise ValueError('Les dates ne correspondent pas à l’exercice.')
            if not any(values[k] and k not in values['exclus'] for k in ACCOUNTS):
                raise ValueError('Au moins un poste doit être renseigné et retenu.')
        else:
            if values['pdl']!=''.join(selected['reference'].split()):
                raise ValueError('Le PDL / PRM et le compteur doivent correspondre.')
            if values['siret'] and values['siret']!=selected['siret']:
                raise ValueError('Vérifiez le SIRET de l’établissement.')
            if doc['categorie'] in ('facture','releve'):
                if not any(values[k] for k in ('reel','estime')) or any(
                        values[k].startswith('-') for k in ('reel','estime')):
                    raise ValueError('Indiquez une consommation positive ou nulle.')
                if values['avoir'] or values['regularisation']:
                    raise ValueError('Vérifiez le classement de cet avoir ou de cette régularisation.')
            if doc['categorie']!='releve' and not all(values[k] for k in ('numero','fournisseur','date')):
                raise ValueError('N° de pièce, fournisseur et date sont obligatoires.')
    return status, values


def control_rows(cur,case,meters,years):
    case_id=case['id']
    cur.execute("""SELECT d.id,d.nom,d.categorie,d.revision,j.statut AS traitement,
            c.ligne,c.statut,c.saisie,c.contexte,c.revision_document,c.version
        FROM accise_documents d JOIN accise_jobs j ON j.document_id=d.id
        LEFT JOIN (SELECT DISTINCT ON (document_id,ligne) * FROM accise_controles
            WHERE dossier_id=%s ORDER BY document_id,ligne,version DESC) c ON c.document_id=d.id
        WHERE d.dossier_id=%s AND d.etat='actif' AND d.extension<>'zip'
        ORDER BY d.id DESC,c.ligne""",(case_id,case_id))
    rows = []
    for record in cur.fetchall():
        row = dict(record)
        row['compta'] = row['categorie'] in BOOKS
        if row['categorie'] not in ENERGY+BOOKS+('inconnu',):
            continue
        row['ligne'] = row['ligne'] or 1
        if row['statut'] and (row['revision_document']!=row['revision'] or
                row['contexte']!=context(case,row['saisie'],meters,years)):
            row['statut']='à revoir'
        rows.append(row)
    return rows


def register_controls(bp, crm, transactional):
    @bp.get('/<int:case_id>/controle')
    @transactional
    def controls(cur,case_id):
        case = db.get_case(cur,case_id)
        meters,years = perimeter(cur,case_id)
        rows=control_rows(cur,case,meters,years)
        scope = request.args.get('perimetre','')
        options = {}
        for m in meters:
            options['site-'+str(m['etablissement_id'])] = m['site']+' · '+m['siret']
            options['pdl-'+str(m['id'])] = 'PDL / PRM · '+m['reference']
        if scope:
            if scope not in options:
                abort(404)
            meters = [m for m in meters if scope in ('site-'+str(m['etablissement_id']),'pdl-'+str(m['id']))]
        selected = {m['id'] for m in meters}
        report = reconcile([r for r in rows if r['compta'] or r['statut']!='valide'
                            or r['saisie']['compteur'] in selected],meters,years)
        return render_template('accise/controls.html',case=case,rows=rows,labels=ACCOUNTS,
                               options=options,scope=scope,**report)

    @bp.route('/<int:case_id>/controle/<int:key>/<int:line>',methods=['GET','POST'])
    @transactional
    def review(cur,case_id,key,line):
        post = request.method=='POST'
        case = db.get_case(cur,case_id,request.form if post else None)
        doc = db.one(cur,"""SELECT d.*,x.pages FROM accise_documents d
            JOIN accise_extractions x ON x.document_id=d.id
            JOIN accise_jobs j ON j.document_id=d.id
            WHERE d.dossier_id=%s AND d.id=%s AND d.etat='actif' AND j.statut='termine'""",(case_id,key))
        if doc['categorie'] not in ENERGY+BOOKS or not 1<=line<=500 or not doc['pages']:
            abort(404)
        accounting = doc['categorie'] in BOOKS
        if accounting and line!=1:
            abort(404)
        cur.execute("""SELECT * FROM accise_controles WHERE document_id=%s AND ligne=%s
                     ORDER BY version DESC""",(key,line))
        history = [dict(x) for x in cur.fetchall()]
        if line>1 and not history:
            db.one(cur,'SELECT id FROM accise_controles WHERE document_id=%s AND ligne=%s',(key,line-1))
        previous = history[0] if history else {}
        version = previous.get('version',0)+1
        meters,years = perimeter(cur,case_id)
        fields = LEDGER if accounting else INVOICE
        source = request.values.get('source',type=int)
        if source is None and previous.get('revision_document')==doc['revision']:
            source = previous['sources'].get('source')
        pages = [p for p in doc['pages'] if not source or p['page']==source]
        if not pages:
            abort(404)
        found,warnings = extract(pages,accounting)
        data = {k:x['value'] for k,x in found.items()}
        data['pages'] = {k:x['page'] for k,x in found.items()}
        if accounting:
            data['exercice'] = doc['exercice_id'] or next((y['id'] for y in years if
                all(str(y[k])==data.get(k) for k in ('debut','fin'))),None)
        else:
            data['compteur'] = next((m['id'] for m in meters if m['reference']==data.get('pdl')),doc['compteur_id'])
            for k in ('numero','fournisseur'):
                if not data.get(k):
                    data[k] = doc[k] or ''
        if previous.get('revision_document')==doc['revision'] and source==previous['sources'].get('source'):
            data = previous['saisie']
        if post:
            if number(request.form.get('version'))!=version or number(request.form.get('piece'))!=doc['revision']:
                abort(409)
            try:
                reason = text(request.form.get('motif'),True)
                status,values = read_form(request.form,fields,doc,meters,years,{p['page'] for p in doc['pages']})
            except ValueError as exc:
                flash(str(exc),'danger')
                data = request.form.to_dict()
                data['pages'] = {k:request.form.get('page_'+k,type=int) for k in fields}
                data['exclus'] = request.form.getlist('exclus')
                for k in ('compteur','exercice'):
                    data[k] = request.form.get(k,type=int)
            else:
                actor = session['user']['id']
                cur.execute("""INSERT INTO accise_controles(dossier_id,document_id,revision_document,
                    ligne,version,auteur,statut,motif,sources,saisie,contexte,moteur)
                    VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (case_id,key,doc['revision'],line,version,actor,status,reason,
                     db.encoded(dict(fields=found,warnings=warnings,source=source)),db.encoded(values),
                     db.encoded(context(case,values,meters,years)),ENGINE))
                db.audit(cur,case_id,actor,'Contrôle documentaire',previous.get('saisie'),
                         dict(document=key,ligne=line,version=version,statut=status,saisie=values),reason)
                if request.form.get('parcours')=='1':
                    return redirect(url_for('accise.documents',case_id=case_id,_anchor='verification'))
                return redirect(url_for('accise.controls',case_id=case_id))
        signed = URLSafeTimedSerializer(crm.app.secret_key,salt='accise-prive-v1').dumps(
            [session['user']['id'],case_id,key,doc['revision']])
        panel = dict(doc=doc,fields=fields,found=found,
            warnings=warnings,accounting=accounting,labels=ACCOUNTS,history=history,version=version,
            meters=meters,years=years,data=data,line=line,signed=signed,source=source)
        if request.values.get('parcours')=='1':
            from .documents import workspace
            view = workspace(crm,cur,case,embedded=True,**panel)
        else:
            view = render_template('accise/review.html',case=case,**panel)
        return view, 422 if post else 200
