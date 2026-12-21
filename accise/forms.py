"""CERFA workflows live under the same database-backed admin guard as studies."""
from datetime import date
from io import BytesIO
from zipfile import ZipFile
from flask import abort, flash, redirect, render_template, request, send_file, session, url_for

from . import database as db, cerfa_pdf as pdf, declarations as dec, tax, jobs
from .domain import number, text, day


def catalogue(cur):
    cur.execute("""SELECT m.id,m.famille,m.reference,m.millesime,m.cerfa,m.sha256,m.url,m.notice,
        m.instant,m.inventaire,m.correspondance,r.id AS revue,r.valide,r.debut,r.fin,r.regimes,
        r.instant AS verification,r.motif,r.auteur FROM accise_modeles m
        LEFT JOIN LATERAL (SELECT * FROM accise_revisions_modeles WHERE modele_id=m.id
        ORDER BY id DESC LIMIT 1) r ON TRUE ORDER BY m.famille,m.millesime DESC,m.id DESC""")
    models=[dict(m) for m in cur.fetchall()]
    previous={}
    for m in reversed(models):
        m['known']=bool(m['correspondance'] and m['correspondance']==pdf.MAPPINGS.get(m['sha256']))
        m['rappel']=(date.today()-(m['verification'] or m['instant']).date()).days>=30
        old=previous.get(m['famille'])
        inv=m['inventaire']
        if old:
            m['diff']=sorted(k for k in set(inv['fields'])|set(old['fields'])
                             if inv['fields'].get(k)!=old['fields'].get(k))
            m['notice_modifiee']=inv['notice']!=old['notice']
        previous[m['famille']]=inv
    return models


def review(cur,actor):
    cur.execute('LOCK TABLE accise_revisions_modeles IN SHARE ROW EXCLUSIVE MODE')
    m=db.one(cur,'SELECT * FROM accise_modeles WHERE id=%s',(number(request.form.get('id')),))
    cur.execute('SELECT max(id) FROM accise_revisions_modeles WHERE modele_id=%s',(m['id'],))
    if str(cur.fetchone()[0] or 0)!=request.form.get('revue'):
        abort(409)
    approve=request.form.get('decision')=='valider'
    a,b=day(request.form.get('debut'),True),day(request.form.get('fin'),True)
    regimes=request.form.getlist('regimes')
    if a>b or not regimes or not set(regimes)<=set(dec.MODELS):
        raise ValueError('Dates ou régimes à vérifier.')
    if approve and (not request.form.get('visa') or not m['correspondance'] or
                    m['correspondance']!=pdf.MAPPINGS.get(pdf.digest(bytes(m['pdf'])))):
        raise ValueError('Validation impossible sans empreinte, correspondance testée et revue humaine.')
    cur.execute("""INSERT INTO accise_revisions_modeles(modele_id,auteur,valide,debut,fin,regimes,motif)
        VALUES(%s,%s,%s,%s,%s,%s,%s)""",(m['id'],actor,approve,a,b,db.encoded(regimes),
                                           text(request.form.get('motif'),True)))


def studies(cur,case_id):
    cur.execute("""SELECT DISTINCT ON (t.exercice_id) t.*,e.debut,e.fin FROM accise_etudes t
        JOIN accise_exercices e ON e.id=t.exercice_id AND e.dossier_id=t.dossier_id
        WHERE t.dossier_id=%s AND NOT t.simulation ORDER BY t.exercice_id,t.id DESC""",(case_id,))
    items=[dict(s) for s in cur.fetchall()]
    return assess(items,tax.fingerprint(cur,case_id))


def assess(items,stamp):
    for s in items:
        s['usable']=(s['empreinte']==stamp and s['resultat']['statut']==tax.f.YES and
            s['resultat']['potentiel'] is not None and bool(s['resultat']['lignes']) and
            all(x['limite'] and x['limite']>=str(date.today()) for x in s['resultat']['lignes']))
    return sorted(items,key=lambda s:s['fin'],reverse=True)


def suitable(models,study):
    choices={}
    if study and study['usable']:
        modes={g['modele'] for g in dec.group(study)}
        for m in models:
            if (m['valide'] and m['known'] and m['debut']<=study['fin']<=m['fin']
                    and modes<=set(m['regimes'])):
                choices[m['id']]=m
    return choices


def check_version(item,study,choices,latest):
    return bool(study and study['usable'] and item['id']==latest and study['id']==item['etude_id']
                and all(k in choices and choices[k]['revue']==v
                        for k,v in item['sources']['versions']))


def record(cur,case,study,choices,actor):
    form=request.form
    if not study or not study['usable']:
        raise ValueError('Étude inutilisable. Vérifiez la conclusion et les délais.')
    cur.execute('SELECT max(id) FROM accise_declarations WHERE dossier_id=%s AND etude_id=%s',
                (case['id'],study['id']))
    previous=cur.fetchone()[0]
    if str(previous or 0)!=form.get('precedent'):
        abort(409)
    reason=text(form.get('motif'),True)
    validate=form.get('action')=='valider'
    if validate:
        old=db.one(cur,'SELECT * FROM accise_declarations WHERE id=%s AND dossier_id=%s',
                   (previous,case['id']))
        if old['valide'] or not check_version(old,study,choices,previous) or not form.get('visa'):
            raise ValueError('Vérifiez la version et confirmez la comparaison avec les sources.')
        files=bytes(old['fichiers'])
        if pdf.digest(files)!=old['sha256']:
            abort(409)
        sources,inputs,values=old['sources'],old['saisie'],old['donnees']
    else:
        selected={}
        for kind in pdf.TYPES:
            raw=form.get('modele_'+kind)
            if raw:
                m=choices.get(number(raw))
                if not m or m['famille']!=kind or str(m['revue'])!=form.get('revue_'+raw):
                    abort(409)
                selected[kind]=m
        if not selected or (form.get('fiche') and 'TIC' not in selected):
            raise ValueError('Sélectionnez un modèle approuvé. La fiche requiert la notice 3310-TIC.')
        cur.execute('SELECT * FROM accise_etablissements WHERE dossier_id=%s',(case['id'],))
        sites={x['siret']:dict(x) for x in cur.fetchall()}
        forms=dict(selected)
        if form.get('fiche')=='seule':
            forms.pop('TIC')
        info=dec.prepare(case,study,form,forms,sites)
        tables,docs={},{}
        for kind,m in forms.items():
            raw=db.one(cur,'SELECT pdf FROM accise_modeles WHERE id=%s',(m['id'],))
            for key,fields in dec.outputs(info,m['correspondance']):
                name=key+'-'+str(m['millesime'])+'.pdf'
                tables[name]=fields
                try:
                    docs[name]=pdf.fill(bytes(raw['pdf']),m['correspondance'],fields)
                except ValueError:
                    raise
                except Exception:
                    raise ValueError('Échec de contrôle du PDF. Aucun export produit.') from None
        if form.get('fiche'):
            info.update(reference=selected['TIC']['reference']+' '+str(selected['TIC']['millesime']),
                        url=selected['TIC']['url'])
            docs['Fiche-teledeclaration.pdf']=pdf.sheet(info)
        files=pdf.package(docs)
        sources=dict(versions=[[m['id'],m['revue']] for m in selected.values()],
                     empreinte=study['empreinte'],documents=[x['controle'] for x in study['resultat']['lignes']])
        inputs={k:text(v) for k,v in form.items() if k not in ('csrf_token','motif','visa')}
        values=dict(info=info,tables=tables,noms=list(docs),
                    pages={name:len(pdf.PdfReader(BytesIO(blob)).pages) for name,blob in docs.items()})
    cur.execute("""INSERT INTO accise_declarations(dossier_id,etude_id,auteur,valide,precedent,motif,
        sources,saisie,donnees,fichiers,sha256) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
        (case['id'],study['id'],actor,validate,previous,reason,db.encoded(sources),db.encoded(inputs),
         db.encoded(values),files,pdf.digest(files)))
    key=cur.fetchone()[0]
    cur.execute("""INSERT INTO accise_historique(dossier_id,auteur,operation,apres,motif)
        VALUES(%s,%s,%s,%s,%s)""",(case['id'],actor,'Validation CERFA' if validate else 'Préparation CERFA',
        db.encoded(dict(version=key,precedent=previous,etude=study['id'])),reason))


def register_forms(bp,crm,transactional):
    @bp.route('/modeles',methods=['GET','POST'])
    @transactional
    def library(cur):
        if request.method=='POST':
            try:
                actor=session['user']['id']
                if request.form.get('action')=='ajouter':
                    form=request.form
                    meta=dict(kind=form.get('famille'),year=number(form.get('annee')),
                              cerfa=text(form.get('cerfa'),True),url=text(form.get('url'),True),
                              notice=number(form.get('notice')))
                    blob=request.files['pdf'].read(8*1024**2+1)
                    if not pdf.register(cur,meta,blob,actor):
                        raise ValueError('Ce fichier figure déjà dans la bibliothèque.')
                else:
                    review(cur,actor)
            except ValueError as exc:
                flash(str(exc),'danger')
            else:
                return redirect(url_for('accise.library'))
        return render_template('accise/library.html',models=catalogue(cur),types=pdf.TYPES,
                               modes=tax.f.MODELS),422 if request.method=='POST' else 200

    @bp.get('/modeles/<int:key>/original')
    def blank(key):
        with crm.get_db().cursor() as cur:
            row=db.one(cur,'SELECT pdf,reference,millesime,sha256 FROM accise_modeles WHERE id=%s',(key,))
        raw=bytes(row['pdf'])
        if pdf.digest(raw)!=row['sha256']:
            abort(409)
        return send_file(BytesIO(raw),as_attachment=True,mimetype='application/pdf',
                         download_name=f"{row['reference']}-{row['millesime']}.pdf")

    @bp.route('/<int:case_id>/cerfa',methods=['GET','POST'])
    @transactional
    def forms(cur,case_id):
        post=request.method=='POST'
        case=db.get_case(cur,case_id,request.form if post else None)
        if post:
            cur.execute('LOCK TABLE accise_regles,accise_revisions_modeles IN SHARE MODE')
        items=studies(cur,case_id)
        wanted=(request.form if post else request.args).get('etude')
        study=next((s for s in items if str(s['id'])==wanted),None) if wanted else (items[0] if items else None)
        if (wanted and not study) or (post and not wanted):
            abort(404)
        models=catalogue(cur)
        choices=suitable(models,study)
        if post:
            try:
                record(cur,case,study,choices,session['user']['id'])
            except ValueError as exc:
                flash(str(exc),'danger')
            else:
                return redirect(url_for('accise.forms',case_id=case_id,etude=study['id']))
        history=[]
        if study:
            cur.execute("""SELECT id,etude_id,auteur,instant,motif,donnees,saisie,sources,valide
                FROM accise_declarations WHERE dossier_id=%s AND etude_id=%s ORDER BY id DESC""",
                (case_id,study['id']))
            history=[dict(r) for r in cur.fetchall()]
        last=history[0] if history else None
        current=last and check_version(last,study,choices,last['id'])
        defaults=dict(adresse=case['profil'].get('siege',''),naf=case['profil'].get('naf',''),
                      representant=case['profil'].get('representant',''))
        if last:
            defaults.update(last['saisie'])
        if post:
            defaults.update(request.form)
        return render_template('accise/forms.html',case=case,studies=items,study=study,models=models,
             choices=choices,history=history,last=last,current=current,defaults=defaults,types=pdf.TYPES,
             groups=dec.group(study) if study and study['usable'] else [],dec=dec),422 if post else 200

    @bp.get('/<int:case_id>/cerfa/<int:key>/<int:index>')
    def form_file(case_id,key,index):
        with crm.get_db().cursor() as cur:
            r=db.one(cur,'SELECT * FROM accise_declarations WHERE id=%s AND dossier_id=%s',(key,case_id))
            study=next((s for s in studies(cur,case_id) if s['id']==r['etude_id']),None)
            cur.execute('SELECT max(id) FROM accise_declarations WHERE dossier_id=%s AND etude_id=%s',
                        (case_id,r['etude_id']))
            latest=cur.fetchone()[0]
            if not check_version(r,study,suitable(catalogue(cur),study),latest):
                abort(409)
        data=bytes(r['fichiers'])
        if pdf.digest(data)!=r['sha256']:
            abort(409)
        if index:
            names=r['donnees']['noms']
            if index>len(names):
                abort(404)
            name=names[index-1]
            with ZipFile(BytesIO(data)) as archive:
                data=archive.read(name)
            if 'page' in request.args:
                page=request.args.get('page',type=int)
                if not page or not 1<=page<=60:
                    abort(404)
                try:
                    image=jobs.analyze(crm,data,'cerfa',preview=page)
                except Exception:
                    abort(404)
                return send_file(BytesIO(image),mimetype='image/png')
        if not r['valide']:
            abort(403)
        return send_file(BytesIO(data),as_attachment=True,
            mimetype='application/pdf' if index else 'application/zip',
            download_name=name if index else f'CERFA-{key}.zip')
