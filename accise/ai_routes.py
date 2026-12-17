"""Admin-only local dialogue and explicit, two-step remote consent."""
from secrets import token_hex
from flask import abort, flash, redirect, render_template, request, session, url_for
from itsdangerous import BadData, URLSafeTimedSerializer

from . import database as db, ai_provider as api, assistant, analysis, jobs
from .domain import number, text


def configure(cur,actor,form):
    cur.execute('SELECT pg_advisory_xact_lock(%s)',(api.LOCK,))
    old=api.settings(cur)
    if str(old['id'])!=form.get('version'):
        abort(409)
    enable=form.get('action')=='activer'
    if form.get('action')=='couper':
        model,budget,price_in,price_out=(old[k] for k in ('modele','plafond','entree','sortie'))
        reason='Désactivation immédiate des nouveaux appels'
    else:
        model=form.get('modele')
        budget,price_in,price_out=(api.decimal(form.get(k,'')) for k in ('plafond','entree','sortie'))
        reason=text(form.get('motif'),True)
        if model not in api.models() or budget>api.ceiling():
            raise ValueError('Modèle non autorisé ou montant supérieur à la limite du serveur.')
        if enable and (not old['autorise'] or not old['cle'] or not form.get('accord')
                       or min(budget,price_in,price_out)<=0):
            raise ValueError('L’activation exige une autorisation serveur, une clé, des tarifs et un budget positifs.')
    cur.execute("""INSERT INTO accise_ia_parametres(auteur,actif,modele,plafond,entree,sortie,motif)
                   VALUES(%s,%s,%s,%s,%s,%s,%s)""",(actor,enable,model,budget,price_in,price_out,reason))


def remember(cur,case_id,actor,version,question,response,operation,call=None):
    cur.execute("""INSERT INTO accise_assistant(dossier_id,auteur,empreinte,question,reponse,operation,appel_id)
                   VALUES(%s,%s,%s,%s,%s,%s,%s)""",(case_id,actor,version,question,response,operation,call))


def prepare(cur,s,cfg,form):
    task=form.get('tache')
    if task not in api.TASKS:
        abort(400)
    case=s['case']
    doc=page=None
    local=[]
    context=s['version']
    if task in ('piece','extraction'):
        doc=number(form.get('document'))
        page=number(form.get('page'))
        row=db.one(cur,"""SELECT d.sha256,d.revision,d.categorie,x.pages,x.moteur
            FROM accise_documents d JOIN accise_extractions x ON d.id=x.document_id
            JOIN accise_jobs j ON j.document_id=d.id WHERE d.dossier_id=%s AND d.id=%s
            AND d.etat='actif' AND j.statut='termine'""",(case['id'],doc))
        selected=next((x for x in row['pages'] if x['page']==page),None)
        if not selected:
            raise ValueError('Page absente de la lecture locale.')
        raw=selected['texte']
        context=f"{row['sha256']}-{row['revision']}-{row['moteur']}"
        local.append('Classement actuel · '+jobs.KINDS[row['categorie']])
        fields,warnings=analysis.extract([selected],row['categorie'] in analysis.BOOKS)
        labels={**analysis.INVOICE,**analysis.LEDGER}
        local.extend(labels[k]+' · '+v['value'] for k,v in fields.items())
        local.extend(warnings)
    elif task=='activite':
        raw=case['profil'].get('industrie') or ''
    elif task=='courrier':
        raw='\n'.join(assistant.missing_items(s))
    else:
        raw='\n'.join(s['alerts']+s['gaps'])
    start=number(form.get('debut','1'))
    end=number(form.get('fin','12'))
    if end<start or end-start>=40:
        raise ValueError('Sélectionnez entre 1 et 40 lignes.')
    snippet=api.mask('\n'.join(raw.splitlines()[start-1:end]),case)
    if not snippet or len(snippet)>3500:
        raise ValueError('Extrait vide ou supérieur à 3 500 caractères. Ajustez les lignes.')
    body=api.payload(cfg,task,snippet)
    key=api.cache_key(body,context,doc,page)
    bound,maximum=api.estimate(cfg,body)
    hit=api.cached(cur,case['id'],key)
    return dict(task=task,source=snippet,body=body,doc=doc,page=page,context=context,config=cfg['id'],
                bound=bound,maximum=maximum,key=key,local=local,hit=hit,nonce=token_hex(16),
                args=dict(tache=task,document=doc or '',page=page or 1,debut=start,fin=end))


def identity(p,actor,case_id):
    return [actor,case_id,p['config'],p['key'],str(p['maximum']),p['nonce']]


def advice(p,result,hit):
    out=['Suggestion à vérifier · '+('lecture en cache' if hit else 'analyse externe')]
    if p['task'] in ('synthese','courrier'):
        extracts=list(dict.fromkeys(i['extrait'] for i in result['indices']))
        if p['task']=='courrier':
            return out[0]+'\n'+assistant.letter(extracts)
        return out[0]+'\nSynthèse des priorités\n'+assistant.lines(extracts,'Relecture manuelle nécessaire.')
    if p['doc']:
        out.append(f"Pièce {p['doc']} · page {p['page']} · catégorie proposée · "+api.CATEGORIES[result['categorie']])
    for item in result['indices']:
        out.append(api.LABELS[item['champ']]+' · « '+item['extrait']+' »')
    if not result['indices']:
        out.append('Aucun extrait suffisamment précis. Contrôle humain nécessaire.')
    return '\n'.join(out)


def register_ai(bp,crm):
    @bp.route('/assistance/parametres',methods=['GET','POST'])
    def ai_settings():
        conn=crm.get_db()
        with conn,conn.cursor() as cur:
            if request.method=='POST':
                try:
                    configure(cur,session['user']['id'],request.form)
                except ValueError as exc:
                    flash(str(exc),'danger')
                else:
                    flash('Paramètres enregistrés.','success')
                return redirect(url_for('accise.ai_settings'))
            cfg=api.settings(cur)
            usage=api.totals(cur)
            cur.execute("""SELECT mois,dossier_id,document_id,modele,statut,count(*) AS appels,
                sum(jetons_entree) AS entree,sum(jetons_sortie) AS sortie,sum(coalesce(cout,maximum)) AS montant
                FROM accise_couts_api GROUP BY mois,dossier_id,document_id,modele,statut
                ORDER BY mois DESC,dossier_id,document_id""")
            ledger=cur.fetchall()
        return render_template('accise/ai_settings.html',cfg=cfg,usage=usage,ledger=ledger,
                               ceiling=api.ceiling(),models=api.models())

    @bp.route('/<int:case_id>/assistant',methods=['GET','POST'])
    def case_ai(case_id):
        conn=crm.get_db()
        actor=session['user']['id']
        back=url_for('accise.case_ai',case_id=case_id)
        signer=URLSafeTimedSerializer(crm.app.secret_key,salt='accise-ai-confirmation-v1')
        p=None
        action=request.form.get('action') if request.method=='POST' else None
        try:
            with conn,conn.cursor() as cur:
                case=db.get_case(cur,case_id)
                s=assistant.snapshot(cur,case)
                cfg=api.settings(cur)
                if action=='question':
                    question=text(request.form.get('question'),True)
                    if len(question)>500:
                        raise ValueError('Limitez la question à 500 caractères.')
                    answer=assistant.answer(cur,s,question)
                    remember(cur,case_id,actor,s['version'],question,answer,'local')
                    return redirect(back+'#dialogue')
                if action in ('preparer','confirmer'):
                    p=prepare(cur,s,cfg,request.form)
                    if action=='confirmer':
                        try:
                            token=signer.loads(request.form.get('accord',''),max_age=300)
                        except BadData:
                            abort(409)
                        p['nonce']=token[-1]
                        if token!=identity(p,actor,case_id):
                            abort(409)
                        if request.form.get('autorisation')!='oui':
                            raise ValueError('Confirmation explicite requise.')
                        if p['hit'] and p['hit']['statut']=='termine':
                            key,result=p['hit']['id'],p['hit']['resultat']
                        else:
                            key,result=api.reserve(cur,case_id,actor,p)
                    else:
                        p['ticket']=signer.dumps(identity(p,actor,case_id))
                elif action:
                    abort(400)
                if action!='confirmer':
                    cur.execute("""SELECT * FROM accise_assistant WHERE dossier_id=%s
                        ORDER BY id DESC LIMIT 25""",(case_id,))
                    messages=cur.fetchall()
                    return render_template('accise/assistant.html',s=s,case=case,p=p,cfg=cfg,
                        questions=assistant.QUESTIONS,tasks=api.TASKS,messages=messages,
                        usage=api.totals(cur),case_usage=api.totals(cur,case_id),limit=api.LIMIT)
        except ValueError as exc:
            flash(str(exc),'danger')
            return redirect(back)
        # Reservation is durable before remote I/O. No automatic retry on an uncertain cost.
        cached=result is not None
        if not cached:
            counts,result=api.invoke(p['body'],p['source'])
            with conn,conn.cursor() as cur:
                api.finish(cur,key,cfg,counts,result)
        if result is None:
            flash('Aucune proposition exploitable. Le dossier reste accessible. Vérifiez le suivi des coûts.','warning')
        else:
            with conn,conn.cursor() as cur:
                remember(cur,case_id,actor,s['version'],api.TASKS[p['task']],
                         advice(p,result,cached),'cache' if cached else 'openai',key)
        return redirect(back+'#dialogue')
