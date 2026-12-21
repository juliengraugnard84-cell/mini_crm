"""Only registered on the guarded Accise blueprint."""
import hashlib
import json
import re
from datetime import date
from decimal import Decimal as D

from flask import abort, flash, redirect, render_template, request, session, url_for

from . import database as db, fiscal as f
from .analysis import BOOKS, ENERGY
from .controls import perimeter, context
from .domain import number, text, urgency
from .reconcile import reconcile


def regulations(cur):
    cur.execute('SELECT DISTINCT ON (code) * FROM accise_regles ORDER BY code, version DESC')
    return {r['code']:dict(r) for r in cur.fetchall()}


def save_rule(cur, actor, form):
    cur.execute('LOCK TABLE accise_regles IN SHARE ROW EXCLUSIVE MODE')
    code = text(form.get('code'),True).upper()
    if not re.fullmatch('[A-Z0-9_-]{2,48}',code):
        raise ValueError('Identifiant de règle invalide.')
    current = regulations(cur).get(code)
    version = current['version']+1 if current else 1
    if number(form.get('version'))!=version:
        abort(409)
    state = form.get('statut')
    if state not in f.STATES:
        abort(400)
    definition = f.definition(form)
    if state in ('valide','archive'):
        if not current or definition!=current['definition'] or form.get('accord')!='oui':
            raise ValueError('Soumettez d’abord la version exacte, puis confirmez la revue.')
        if state=='valide' and (current['statut']!='verification' or definition['modele']=='autre'):
            raise ValueError('Validation impossible sans version à vérifier et méthode prise en charge.')
    cur.execute("""INSERT INTO accise_regles(code,version,auteur,statut,definition,motif)
        VALUES(%s,%s,%s,%s,%s,%s)""",(code,version,actor,state,db.encoded(definition),
                                      text(form.get('motif'),True)))


def fingerprint(cur, case_id):
    return fingerprints(cur,[case_id])[case_id]


def fingerprints(cur, ids):
    cur.execute("""SELECT d.id,d.revision,(SELECT coalesce(max(id),0) FROM accise_regles),
        (SELECT coalesce(max(id),0) FROM accise_controles WHERE dossier_id=d.id),
        (SELECT jsonb_agg(jsonb_build_array(p.id,p.revision,p.etat,j.statut) ORDER BY p.id)
          FROM accise_documents p JOIN accise_jobs j ON j.document_id=p.id WHERE p.dossier_id=d.id)
        FROM accise_dossiers d WHERE d.id=ANY(%s)""",(ids,))
    return {row[0]:hashlib.sha256(json.dumps([f.ENGINE,*row[1:]]).encode()).hexdigest()
            for row in cur.fetchall()}


def evidence(cur,case,year,meters,years):
    cur.execute("""SELECT d.id,d.nom,d.revision,d.categorie,c.id AS controle,c.ligne,c.statut,
            c.revision_document,c.saisie,c.contexte,c.version
        FROM accise_documents d LEFT JOIN (
          SELECT DISTINCT ON (document_id,ligne) * FROM accise_controles WHERE dossier_id=%s
          ORDER BY document_id,ligne,version DESC) c ON c.document_id=d.id
        WHERE d.dossier_id=%s AND d.etat='actif' AND d.extension<>'zip' ORDER BY d.id,c.ligne""",
        (case['id'],case['id']))
    rows, invoices, ledgers, issues, adjustments = [],[],[],[],[]
    meter_map = {m['id']:m for m in meters}
    for record in cur.fetchall():
        row = dict(record)
        kind = row['categorie']
        if kind not in ENERGY+BOOKS+('inconnu',):
            continue
        v = row['saisie']
        if not v or row['revision']!=row['revision_document'] or row['statut']=='brouillon' or (
                row['contexte']!=context(case,v,meters,years)):
            issues.append(f"Pièce {row['id']} à contrôler")
            continue
        if row['statut']=='ecarte':
            continue
        row['compta'] = kind in BOOKS
        if row['compta']:
            if v.get('exercice')==year['id']:
                ledgers.append(row)
            continue
        if v['fin']<str(year['debut']) or v['debut']>str(year['fin']):
            continue
        if v['debut']<str(year['debut']) or v['fin']>str(year['fin']):
            issues.append(f"Pièce {row['id']} à ventiler par exercice")
            continue
        if kind in ('avoir','regularisation'):
            adjustments.append(row)
            continue
        rows.append(row)
        if kind!='facture':
            issues.append('Rapprocher le relevé de sa facture')
            continue
        meter = meter_map[v['compteur']]
        if D(v.get('estime') or 0) or not v.get('reel') or not v.get('taxe') or not v.get('base'):
            issues.append(f"Pièce {row['id']} · relevé réel, taxe ou assiette manquants")
            continue
        qty = D(v['reel'])/1000
        if qty<=0 or D(v['taxe'])<0:
            issues.append(f"Pièce {row['id']} · vérifier les signes ou le volume")
            continue
        invoices.append(dict(ref=f"Pièce {row['id']} · ligne {row['ligne']}",controle=row['controle'],
            version=row['version'],site=meter['site'],siret=meter['siret'],pdl=meter['reference'],
            numero=v['numero'],date=v['date'],debut=v['debut'],fin=v['fin'],mwh=str(qty),
            facturee=v['taxe'],taux=v['taux'] if 'taux' in v else ''))
    report = reconcile(rows,meters,[year])
    if report['gaps'] or not meters:
        issues.append('Couverture des compteurs incomplète')
    for msg in report['alerts']:
        if any(s in msg for s in ('Chevauchement','Doublon','Assiette','Écart','Hors période','titulaire')):
            issues.append(msg)
    return dict(invoices=invoices,issues=issues,ledgers=ledgers,adjustments=adjustments,
                mwh=str(sum((D(i['mwh']) for i in invoices),D(0))))


def parse(form, evidence, year, active):
    sim = form.get('action')=='simulation'
    if form.get('action') not in ('simulation','etude'):
        abort(400)
    criteria = {k:form.get(k,'inconnu') for k in f.CRITERIA}
    if not all(v in ('oui','non','inconnu') for v in criteria.values()):
        abort(400)
    inputs = dict(simulation=sim,confirme=form.get('confirme')=='oui',criteres=criteria,
                  motif=text(form.get('motif'),True),issues=list(evidence['issues']),
                  mwh=evidence['mwh'],cloture=str(year['fin']),lignes=[],compta={},
                  supplement=str(f.decimal(form.get('supplement') or '0')))
    if not sim and D(inputs['supplement']):
        raise ValueError('Les MWh hypothétiques sont réservés à la simulation.')
    if evidence['adjustments'] and not form.get('rapproche'):
        inputs['issues'].append('Avoirs et régularisations non rapprochés')
    for k in f.LEDGER:
        if form.get(k):
            inputs['compta'][k]=str(f.decimal(form[k],True))
    selected = {}
    for i in evidence['invoices']:
        prefix = str(i['controle'])+'_'
        code = form.get(prefix+'regle','')
        if code=='hors':
            continue
        if code not in active:
            raise ValueError('Sélectionnez une règle validée pour chaque ligne ou indiquez hors demande.')
        selected[code]=active[code]
        item = dict(i,regle=code,evenement=text(form.get(prefix+'evenement')),
                    exception=text(form.get(prefix+'exception')),
                    justification=text(form.get(prefix+'justification')),
                    visa=form.get(prefix+'visa')=='oui',
                    normal=str(f.decimal(form.get(prefix+'normal',''))))
        for k in ('eligible','supportee','avoir','ajustement','deja'):
            item[k]=str(f.decimal(form.get(prefix+k,''),k=='ajustement'))
        inputs['lignes'].append(item)
    if any(v['definition']['reference'] for v in selected.values()) and len(evidence['ledgers'])!=1:
        inputs['issues'].append('Une source comptable rapprochée est nécessaire')
    return inputs,selected


def alerts(cur,today):
    cur.execute("""SELECT t.dossier_id,t.exercice_id,t.echeance,t.empreinte,d.entreprise
        FROM (SELECT DISTINCT ON (dossier_id,exercice_id) * FROM accise_etudes
              WHERE NOT simulation ORDER BY dossier_id,exercice_id,id DESC) t
        JOIN accise_dossiers d ON d.id=t.dossier_id WHERE d.statut<>'clos'
        AND t.echeance<=%s::date+90 ORDER BY t.echeance""",(today,))
    result = []
    rows = cur.fetchall()
    stamps = fingerprints(cur,list({r['dossier_id'] for r in rows})) if rows else {}
    for r in rows:
        label = urgency(r['echeance'],today)
        if r['empreinte']!=stamps[r['dossier_id']]:
            label='Étude à reprendre · ancienne échéance'
        result.append(dict(r,alerte=label))
    return result


def register_fiscal(bp,crm,transactional):
    @bp.route('/referentiel',methods=['GET','POST'])
    @transactional
    def registry(cur):
        if request.method=='POST':
            try:
                save_rule(cur,session['user']['id'],request.form)
            except ValueError as exc:
                flash(str(exc),'danger')
            else:
                return redirect(url_for('accise.registry'))
        rules = regulations(cur)
        row = rules.get(request.args.get('code'))
        examples = list(f.examples())
        idx = request.args.get('exemple',type=int)
        data = row['definition'] if row else examples[idx] if idx is not None and 0<=idx<len(examples) else {}
        cur.execute('SELECT * FROM accise_regles ORDER BY id DESC')
        return render_template('accise/registry.html',f=f,rules=rules,row=row,examples=examples,
            data=request.form or data,history=cur.fetchall()),422 if request.method=='POST' else 200

    @bp.route('/<int:case_id>/fiscalite',methods=['GET','POST'])
    @transactional
    def tax(cur,case_id):
        post = request.method=='POST'
        case = db.get_case(cur,case_id,request.form if post else None)
        meters,years = perimeter(cur,case_id)
        year_id = request.values.get('exercice',type=int)
        year = next((y for y in years if y['id']==year_id),None) if year_id else (years[-1] if years else None)
        if (post or year_id) and not year:
            abort(404)
        if post:
            cur.execute('LOCK TABLE accise_regles IN SHARE MODE')
        stamp = fingerprint(cur,case_id)
        active = {k:v for k,v in regulations(cur).items() if v['statut']=='valide'}
        data = evidence(cur,case,year,meters,years) if year else {}
        today = date.today()
        scenario = None
        if post and request.form.get('action')=='hypothese':
            try:
                scenario = f.scenario(request.form)
            except ValueError as exc:
                flash(str(exc),'danger')
        elif post:
            if request.form.get('empreinte')!=stamp:
                abort(409)
            try:
                inputs,selected = parse(request.form,data,year,active)
                result = f.compute(inputs,{k:r['definition'] for k,r in selected.items()},today)
                result['comparaison'] = f.compare(inputs,active)
            except ValueError as exc:
                flash(str(exc),'danger')
            else:
                limits = [i['limite'] for i in result['lignes'] if i['limite']]
                limit = min((x for x in limits if x>=str(today)),default=max(limits,default=None))
                actor = session['user']['id']
                cur.execute("""INSERT INTO accise_etudes(dossier_id,exercice_id,auteur,empreinte,moteur,
                      sources,parametres,resultat,simulation,echeance)
                      VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                      (case_id,year['id'],actor,stamp,f.ENGINE,db.encoded(dict(regles=selected,**data)),
                       db.encoded(inputs),db.encoded(result),inputs['simulation'],limit))
                key = cur.fetchone()[0]
                cur.execute("""INSERT INTO accise_historique(dossier_id,auteur,operation,apres,motif)
                    VALUES(%s,%s,%s,%s,%s)""",(case_id,actor,'Simulation' if inputs['simulation'] else
                    'Étude fiscale',db.encoded(dict(etude=key,exercice=year['id'])),inputs['motif']))
                return redirect(url_for('accise.tax',case_id=case_id,exercice=year['id']))
        studies = []
        if year:
            cur.execute("""SELECT * FROM accise_etudes WHERE dossier_id=%s AND exercice_id=%s
                           ORDER BY id DESC""",(case_id,year['id']))
            seen = set()
            for r in cur.fetchall():
                expired = any(i['limite'] and not i['expire'] and i['limite']<str(today) for i in r['resultat']['lignes'])
                stale = expired or r['empreinte']!=stamp or r['simulation'] in seen
                seen.add(r['simulation'])
                studies.append(dict(r,obsolete=stale))
        return render_template('accise/tax.html',case=case,years=years,year=year,f=f,active=active,
            data=data,stamp=stamp,studies=studies,scenario=scenario),422 if post and not scenario else 200
