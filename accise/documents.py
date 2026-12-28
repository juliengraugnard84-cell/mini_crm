"""Administrative document actions. All routes inherit the Accise blueprint guard."""
from functools import wraps
from io import BytesIO

from flask import abort, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from itsdangerous import BadData, URLSafeTimedSerializer
from werkzeug.exceptions import HTTPException

from . import database as db, intake, jobs
from .domain import number, text


def progress(cur, case_id):
    cur.execute("""SELECT count(*) AS total,
        count(*) FILTER(WHERE j.statut IN ('traitement','attente')) AS restant,
        count(*) FILTER(WHERE j.statut='erreur') AS erreurs,
        count(*) FILTER(WHERE d.extension<>'zip' AND j.statut='termine') AS analyses,
        count(*) FILTER(WHERE d.categorie NOT IN ('archive','inconnu')) AS classes,
        count(*) FILTER(WHERE d.extension<>'zip' AND NOT d.verifie AND j.statut='termine') AS verifier
        FROM accise_documents d JOIN accise_jobs j ON j.document_id=d.id
        WHERE dossier_id=%s AND etat='actif'""",(case_id,))
    return dict(cur.fetchone())


def get_doc(cur,case_id,key,lock=False):
    return db.one(cur,"""SELECT d.*,j.statut,j.erreur,j.total_zip,j.position_zip,j.doublons
        FROM accise_documents d JOIN accise_jobs j ON d.id=j.document_id
        WHERE d.dossier_id=%s AND d.id=%s""" + (" FOR UPDATE OF d,j" if lock else ''),(case_id,key))


def classify(cur,doc,form):
    case_id=doc['dossier_id']
    kind=form.get('categorie')
    if kind not in jobs.KINDS or kind=='archive' or doc['extension']=='zip':
        raise ValueError('Catégorie invalide.')
    fields={'categorie':kind, 'fournisseur':text(form.get('fournisseur')),
            'numero':text(form.get('numero')).upper() or None}
    year=number(form['annee']) if form.get('annee') else None
    if year and not 1900<=year<=2200:
        raise ValueError('Année invalide.')
    fields['annee']=year
    for name in ('etablissement','compteur','exercice'):
        key=name+'_id'
        selected=number(form[key]) if form.get(key) else None
        if selected:
            row=db.one(cur,f'SELECT * FROM accise_{name}s WHERE id=%s AND dossier_id=%s',(selected,case_id))
            if name=='compteur':
                if fields['etablissement_id'] and fields['etablissement_id']!=row['etablissement_id']:
                    raise ValueError('Le compteur appartient à un autre établissement.')
                fields['etablissement_id']=row['etablissement_id']
        fields[key]=selected
    fields['verifie']=kind!='inconnu'
    cur.execute("""UPDATE accise_documents SET categorie=%(categorie)s,fournisseur=%(fournisseur)s,
        numero=%(numero)s,annee=%(annee)s,etablissement_id=%(etablissement_id)s,
        compteur_id=%(compteur_id)s,exercice_id=%(exercice_id)s,verifie=%(verifie)s,
        revision=revision+1 WHERE id=%(id)s""",dict(fields,id=doc['id']))
    return fields


def workspace(crm,cur,case,**review):
    from .operations import overview
    from .analysis import ENERGY, BOOKS
    case_id = case['id']
    counts=progress(cur,case_id)
    cur.execute("""SELECT d.*,j.statut,j.erreur,j.total_zip,j.position_zip,j.doublons,
        lecture.ocr,lecture.illisibles,
        EXISTS(SELECT 1 FROM accise_documents other
          LEFT JOIN accise_extractions ext ON ext.document_id=other.id
          WHERE other.dossier_id=d.dossier_id AND other.id<>d.id AND other.etat='actif'
            AND ((d.numero IS NOT NULL AND other.numero=d.numero) OR ext.empreinte=x.empreinte)) AS similaire
        FROM accise_documents d JOIN accise_jobs j ON j.document_id=d.id
        LEFT JOIN accise_extractions x ON x.document_id=d.id
        LEFT JOIN LATERAL (
            SELECT count(*) FILTER (WHERE p->>'methode'='ocr') AS ocr,
                   array_agg((p->>'page')::int ORDER BY (p->>'page')::int)
                       FILTER (WHERE btrim(coalesce(p->>'texte',''))='') AS illisibles
            FROM jsonb_array_elements(x.pages) p
        ) lecture ON TRUE
        WHERE d.dossier_id=%s ORDER BY d.id DESC""",(case_id,))
    rows=[dict(r) for r in cur.fetchall()]
    data,version = overview(cur,case)
    volumes = dict(data['volumes']).get(('Entreprise','Ensemble du dossier'))
    for doc in rows:
        doc['lines'] = [r for r in data['rows'] if r['id']==doc['id']]
    if counts['restant']:
        jobs.start(crm)
    return render_template('accise/documents.html',case=case,rows=rows,counts=counts,kinds=jobs.KINDS,
        overview=data,token=version,volumes=volumes,reviewable=ENERGY+BOOKS,
        limit=min(int(crm.app.config.get('MAX_CONTENT_LENGTH') or intake.MAX_FILE),intake.MAX_FILE)//intake.MB,
        **review)


def register_documents(bp,crm):
    def index(case_id):
        return redirect(url_for('accise.documents',case_id=case_id))

    def action(fn):
        @wraps(fn)
        def run(case_id,**kw):
            conn=crm.get_db()
            try:
                with conn, conn.cursor() as cur:
                    db.one(cur,'SELECT id FROM accise_dossiers WHERE id=%s FOR UPDATE',(case_id,))
                    message=fn(cur,case_id,session['user']['id'],**kw)
            except HTTPException:
                raise
            except ValueError as exc:
                flash(str(exc),'danger')
            except Exception:
                crm.app.logger.error('Échec de l’enregistrement documentaire Accise.')
                flash('Échec de l’enregistrement. Vérifiez le stockage avant de réessayer.','danger')
            else:
                flash(message,'success')
                jobs.start(crm)
                if request.form.get('parcours')=='1' and kw.get('key'):
                    from .analysis import ENERGY, BOOKS
                    if request.form.get('categorie') in ENERGY+BOOKS:
                        return redirect(url_for('accise.review',case_id=case_id,key=kw['key'],
                                                line=1,parcours=1,_anchor='verification'))
                    return redirect(url_for('accise.documents',case_id=case_id,_anchor='verification'))
            return index(case_id)
        return run

    def token():
        return URLSafeTimedSerializer(crm.app.secret_key,salt='accise-prive-v1')

    @bp.get('/<int:case_id>/documents')
    def documents(case_id):
        with crm.get_db().cursor() as cur:
            case=db.get_case(cur,case_id)
            return workspace(crm,cur,case)

    @bp.get('/<int:case_id>/documents/progression')
    def document_progress(case_id):
        with crm.get_db().cursor() as cur:
            db.get_case(cur,case_id)
            counts=progress(cur,case_id)
        if counts['restant']:
            jobs.start(crm)
        return jsonify(counts)

    @bp.post('/<int:case_id>/documents')
    @action
    def upload(cur,case_id,actor):
        uploads=request.files.getlist('documents')
        if not 1<=len(uploads)<=intake.MAX_FILES:
            raise ValueError('Choisissez entre 1 et 300 fichiers.')
        # Check the whole batch before writing any original.
        total=0
        for position,f in enumerate(uploads,1):
            try:
                ext=intake.filename(f.filename)
                data=f.read(intake.MAX_FILE+1)
                total+=len(data)
                if total>intake.MAX_FILE:
                    raise intake.InvalidFile('Limite de 50 Mo par lot.')
                intake.validate(data,ext)
            except intake.InvalidFile as exc:
                # Flash messages are stored in the session. Keep filenames out.
                raise ValueError(f'Fichier n° {position} sur {len(uploads)} · {exc} Aucun fichier importé.') from exc
            f.seek(0)
            del data
        added=sum(jobs.enqueue(crm,cur,case_id,actor,f.filename,f.read()) for f in uploads)
        return f'{added} fichier(s) reçu(s) · {len(uploads)-added} doublon(s) écarté(s).'

    @bp.post('/<int:case_id>/documents/relancer')
    @action
    def retry_failed(cur,case_id,actor):
        # Preserve the ZIP cursor, the original and every human decision.
        cur.execute("""UPDATE accise_jobs j SET statut='attente',maj=now(),essais=0,erreur=NULL
                       FROM accise_documents d
                       WHERE d.id=j.document_id AND d.dossier_id=%s AND d.etat='actif'
                         AND j.statut='erreur'
                       RETURNING d.id,d.dossier_id""",(case_id,))
        retried=cur.fetchall()
        for doc in retried:
            jobs.log(cur,dict(doc,auteur=actor),'Relancer',dict(statut='attente'),
                     'Relance groupée des lectures en erreur',dict(statut='erreur'))
        return f'{len(retried)} lecture(s) remise(s) en attente.'

    @bp.get('/<int:case_id>/documents/<int:key>')
    def document(case_id,key):
        with crm.get_db().cursor() as cur:
            case=db.get_case(cur,case_id)
            doc=get_doc(cur,case_id,key)
            cur.execute('SELECT * FROM accise_extractions WHERE document_id=%s',(key,))
            extraction=cur.fetchone()
            options={}
            for table in ('etablissements','compteurs','exercices'):
                cur.execute(f'SELECT * FROM accise_{table} WHERE dossier_id=%s ORDER BY id',(case_id,))
                options[table]=cur.fetchall()
            cur.execute("""SELECT id,nom,version FROM accise_documents WHERE dossier_id=%s AND
                         (id=%s OR precedent_id=%s OR id=%s)""",(case_id,doc['precedent_id'],key,doc['archive_id']))
            related=cur.fetchall()
        signed=token().dumps([session['user']['id'],case_id,key,doc['revision']])
        return render_template('accise/document.html',case=case,doc=doc,options=options,
            extraction=extraction,related=related,kinds=jobs.KINDS,signed=signed)

    @bp.get('/<int:case_id>/documents/<int:key>/original')
    def original(case_id,key):
        try:
            values=token().loads(request.args.get('jeton',''),max_age=300)
        except BadData:
            abort(403)
        with crm.get_db().cursor() as cur:
            doc=get_doc(cur,case_id,key)
            if values!=[session['user']['id'],case_id,key,doc['revision']]:
                abort(403)
            try:
                data=intake.read(crm,doc)
            except Exception:
                abort(503)
            preview = 'page' in request.args
            if preview:
                page = request.args.get('page',type=int)
                if not page or page<1 or doc['extension'] not in ('pdf','png','jpeg','jpg'):
                    abort(404)
                try:
                    data = jobs.analyze(crm,data,doc['extension'],preview=page)
                except Exception:
                    abort(422)
            jobs.log(cur,dict(doc,auteur=session['user']['id']),'Aperçu' if preview else 'Téléchargement',{},'Consultation de l’original')
        crm.get_db().commit()
        if preview:
            return send_file(BytesIO(data),mimetype='image/png')
        response=send_file(BytesIO(data),as_attachment=True,download_name=doc['nom'].split('/')[-1],
                           mimetype='application/octet-stream')
        response.headers['X-Content-Type-Options']='nosniff'
        return response

    @bp.post('/<int:case_id>/documents/<int:key>')
    @action
    def update_document(cur,case_id,actor,key):
        doc=get_doc(cur,case_id,key,True)
        if doc['etat']!='actif' or number(request.form.get('revision'))!=doc['revision']:
            raise ValueError('Version modifiée ou retirée. Rouvrez la pièce.')
        reason=text(request.form.get('motif'),True)
        choice=request.form.get('action')
        if choice=='remplacer':
            f=request.files.get('fichier')
            if not f:
                raise ValueError('Sélectionnez le nouvel original.')
            jobs.enqueue(crm,cur,case_id,actor,f.filename,f.read(intake.MAX_FILE+1),previous=doc,reason=reason)
            return 'Nouvelle version déposée. L’ancienne est conservée.'
        if choice=='retirer':
            cur.execute("UPDATE accise_documents SET etat='retire',revision=revision+1 WHERE id=%s",(key,))
            jobs.cancel(cur,key)
            after={'etat':'retire'}
        elif choice=='relancer' and doc['statut']=='erreur':
            cur.execute("""UPDATE accise_jobs SET statut='attente',maj=now(),essais=0,erreur=NULL
                           WHERE document_id=%s""",(key,))
            after={'statut':'attente'}
        elif choice=='classer' and doc['statut'] in ('termine','erreur'):
            values = request.form
            if values.get('parcours')=='1':
                values = {k:str(doc[k] or '') for k in ('annee','numero','fournisseur','etablissement_id',
                                                        'compteur_id','exercice_id')}
                values['categorie'] = request.form.get('categorie')
            after=classify(cur,doc,values)
        else:
            abort(400)
        jobs.log(cur,dict(doc,auteur=actor),choice.capitalize(),after,reason,doc)
        return 'Modification enregistrée dans l’historique.'
