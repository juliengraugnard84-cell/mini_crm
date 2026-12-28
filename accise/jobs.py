"""Persistent queue. One PostgreSQL session lock, no transaction during OCR."""
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
import unicodedata
from zipfile import ZipFile, BadZipFile

from . import database as db
from . import intake as files

KINDS = dict(facture='Facture d’électricité', regularisation='Facture de régularisation',
             avoir='Avoir', liasse='Liasse fiscale', bilan='Bilan', resultat='Compte de résultat',
             annexe='Annexe comptable', mandat='Mandat', attestation='Attestation fiscale',
             activite='Justificatif d’activité', contrat='Contrat de fourniture',
             releve='Relevé de consommation', courrier='Courrier administratif',
             decision='Décision de remboursement', formulaire='Formulaire fiscal',
             inconnu='À identifier', archive='Archive ZIP')
RULES = (
    ('decision',r'decision.{0,30}remboursement|avis de remboursement'),
    ('mandat',r'\bmandat\b|procuration'), ('attestation',r'attestation'),
    ('activite',r'kbis|justificatif d.activite'), ('formulaire',r'3310.tic|2040.tic'),
    ('liasse',r'liasse fiscale|\b(?:205[02]|2033)[- ](?:sd|[ab])\b|'
              r'(?:dgfip|cerfa|liasse|bilan)\D{0,15}(?:205[02]|2033)\b|^(?:205[02]|2033)(?:\.pdf|$)'),
    ('formulaire',r'cerfa'), ('resultat',r'compte de resultat'),
    ('annexe',r'annexe comptable'), ('bilan',r'\bbilan\b'),
    ('avoir',r'\bfacture d.avoir\b|(?:^|\n)\s*avoir\b'),
    ('regularisation',r'facture de regularisation|regularisation de consommation'),
    ('facture',r'facture'), ('contrat',r'contrat de fourniture'),
    ('releve',r'releve de consommation|courbe de charge'),
    ('courrier',r'direction generale des finances|courrier administratif'))
SUPPLIERS = ('TotalEnergies','Engie','EDF','Endesa','Primeo','Alterna','GEG','MET France',
             'GazelEnergie','Vattenfall','Plénitude','OHM Énergie','Mint Énergie','Ekwateur')
LOCK = 817420104
_guard = threading.Lock()


def plain(value):
    return ''.join(c for c in unicodedata.normalize('NFKD',value.lower()) if not unicodedata.combining(c))


def classify(pages, name):
    text = plain('\n'.join(p['texte'] for p in pages))
    kind = 'inconnu'
    for source in (text[:16000], plain(name).replace('_',' ')):
        for key, pattern in RULES:
            if re.search(pattern, source):
                kind = key
                break
        if kind!='inconnu':
            break
    if kind=='facture' and not re.search(r'electri|kwh|mwh|pdl|prm|ticfe|cspe',text):
        kind='inconnu'
    if kind=='facture' and 'gaz naturel' in text and not re.search(r'electri|pdl|prm|ticfe|cspe',text):
        kind='inconnu'
    supplier = next((s for s in SUPPLIERS if re.search(r'\b'+re.escape(plain(s))+r'\b',text)),None)
    match = re.search(r'\b(?:facture|avoir)\s*(?:numero|n[o°º]?\.?|#|:)\s*[:\-]?\s*([a-z0-9][a-z0-9./_-]{2,60})',text)
    number = match[1].upper() if match and any(c.isdigit() for c in match[1]) else None
    content = files.digest(' '.join(text.split()).encode()) if len(text.strip())>=30 else None
    return dict(categorie=kind, fournisseur=supplier, numero=number),content


def analyze(crm, data, ext, preview=None):
    env = {k:v for k,v in os.environ.items() if k.upper() in
           ('PATH','SYSTEMROOT','WINDIR','TEMP','TMP','LANG','ACCISE_TESSERACT','ACCISE_TESSDATA')}
    env['OMP_THREAD_LIMIT']='1'
    hosted = not crm.LOCAL_MODE and os.getenv('RENDER_EXTERNAL_HOSTNAME')=='mini-crm-6fed.onrender.com'
    env['ACCISE_OCR_ENABLED']=os.getenv('ACCISE_OCR_ENABLED','1' if crm.LOCAL_MODE or hosted else '0')
    if hosted:
        env.setdefault('ACCISE_TESSDATA',str(Path(__file__).with_name('ocr')))
        if not env.get('ACCISE_TESSERACT'):
            env['ACCISE_OCR_ENGINE']='tesserocr'
    model = Path(crm.app.root_path)/'instance'/'local_crm'/'ocr'
    if crm.LOCAL_MODE:
        if not (model/'fra.traineddata').is_file():
            model = Path(__file__).with_name('ocr')
        if (model/'fra.traineddata').is_file():
            env.setdefault('ACCISE_TESSDATA',str(model))
    binary = Path(crm.app.root_path)/'venv'/'Scripts'/'python.exe'
    python = str(binary) if crm.LOCAL_MODE and os.name=='nt' and binary.is_file() else sys.executable
    command = [python,'-I',str(Path(__file__).with_name('extract.py')),ext]
    if preview:
        command.append(str(preview))
    result = subprocess.run(command,
                            input=data,capture_output=True,env=env,timeout=100,
                            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if result.returncode:
        raise files.InvalidFile('Lecteur interrompu. Vérifiez la taille et les dépendances.')
    if preview and result.stdout.startswith(b'\x89PNG'):
        return result.stdout
    payload = json.loads(result.stdout)
    if 'error' in payload:
        raise files.InvalidFile(payload['error'])
    return payload['pages']


def log(cur,doc,action,after,reason,before=None):
    cur.execute("""INSERT INTO accise_historique(dossier_id,auteur,operation,avant,apres,motif)
                   VALUES(%s,%s,%s,%s,%s,%s)""",(doc['dossier_id'],doc['auteur'],action,
                   db.encoded(before) if before else None,db.encoded(dict(after,document_id=doc['id'])),reason))


def enqueue(crm,cur,case_id,actor,name,data,parent=None,previous=None,reason='Dépôt administrateur'):
    ext = files.filename(name, parent is not None)
    total = files.validate(data,ext)
    digest = files.digest(data)
    cur.execute("SELECT id FROM accise_documents WHERE dossier_id=%s AND sha256=%s AND etat='actif'",
                (case_id,digest))
    duplicate = cur.fetchone()
    if duplicate:
        if previous:
            raise files.InvalidFile('Ce fichier est déjà actif dans le dossier.')
        log(cur,dict(id=duplicate[0],dossier_id=case_id,auteur=actor),'Doublon écarté',
            dict(archive=parent,nom=name),'Empreinte identique')
        return False
    if previous:
        if ext=='zip' or previous['extension']=='zip':
            raise files.InvalidFile('Déposez les archives séparément.')
        cur.execute("UPDATE accise_documents SET etat='remplace',revision=revision+1 WHERE id=%s",(previous['id'],))
        cancel(cur,previous['id'])
    key=files.store(crm,case_id,data,ext)
    doc=db.one(cur,"""INSERT INTO accise_documents(dossier_id,auteur,nom,extension,taille,cle,sha256,
                    archive_id,precedent_id,version,categorie) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING *""",(case_id,actor,name,ext,len(data),key,digest,parent,
                    previous['id'] if previous else None,previous['version']+1 if previous else 1,
                    'archive' if total else 'inconnu'))
    cur.execute('INSERT INTO accise_jobs(document_id,total_zip) VALUES(%s,%s)',(doc['id'],total))
    log(cur,doc,'Remplacement' if previous else 'Import documentaire',doc,reason,previous)
    return True


def cancel(cur,key):
    cur.execute("""UPDATE accise_jobs SET statut='annule',maj=now() WHERE document_id=%s
                   AND statut<>'termine'""",(key,))


def expand(crm,conn,doc,data):
    with ZipFile(BytesIO(data)) as archive:
        entries=files.inventory(archive)
        start=doc['position_zip']
        for pos,entry in enumerate(entries[start:start+12],start+1):
            with archive.open(entry) as stream:
                raw=stream.read(files.MAX_FILE+1)
            with conn, conn.cursor() as cur:
                cur.execute("SELECT id FROM accise_dossiers WHERE id=%s FOR UPDATE",(doc['dossier_id'],))
                cur.execute("SELECT etat FROM accise_documents WHERE id=%s FOR UPDATE",(doc['id'],))
                if cur.fetchone()[0]!='actif':
                    return
                added=enqueue(crm,cur,doc['dossier_id'],doc['auteur'],entry.filename,raw,parent=doc['id'],
                              reason='Décompression de l’archive')
                cur.execute("""UPDATE accise_jobs SET position_zip=%s,doublons=doublons+%s,maj=now()
                               WHERE document_id=%s""",(pos,int(not added),doc['id']))
        with conn, conn.cursor() as cur:
            cur.execute("""UPDATE accise_jobs SET statut=CASE WHEN position_zip=total_zip
                        THEN 'termine' ELSE 'attente' END, essais=0,maj=now()
                        WHERE document_id=%s AND statut='traitement'""",(doc['id'],))


def process(crm,conn,doc):
    data=files.read(crm,doc)
    if doc['extension']=='zip':
        expand(crm,conn,doc,data)
        return
    pages=analyze(crm,data,doc['extension'])
    props,content=classify(pages,doc['nom'])
    with conn, conn.cursor() as cur:
        cur.execute("SELECT etat FROM accise_documents WHERE id=%s FOR UPDATE",(doc['id'],))
        if cur.fetchone()[0]!='actif':
            return
        cur.execute("""INSERT INTO accise_extractions(document_id,pages,empreinte,proposition,moteur)
                       VALUES(%s,%s,%s,%s,'local-v1')""",(doc['id'],db.encoded(pages),content,db.encoded(props)))
        cur.execute("""UPDATE accise_documents SET categorie=%s, fournisseur=%s,numero=%s,revision=revision+1
                       WHERE id=%s AND NOT verifie""",(props['categorie'],props['fournisseur'],props['numero'],doc['id']))
        cur.execute("UPDATE accise_jobs SET statut='termine',maj=now() WHERE document_id=%s",(doc['id'],))
        log(cur,doc,'Extraction locale',dict(props,pages=len(pages)),'Proposition à contrôler')


def drain(crm,conn):
    # The lock lives across commits and is released on process death.
    with conn, conn.cursor() as cur:
        cur.execute('SELECT pg_try_advisory_lock(%s)',(LOCK,))
        if not cur.fetchone()[0]:
            return
    try:
        while True:
            with conn, conn.cursor() as cur:
                cur.execute("""SELECT d.*,j.position_zip,j.essais FROM accise_jobs j
                    JOIN accise_documents d ON d.id=j.document_id
                    WHERE j.statut IN ('attente','traitement') AND d.etat='actif'
                    ORDER BY j.maj,j.document_id LIMIT 1 FOR UPDATE OF j""")
                row=cur.fetchone()
                if not row:
                    break
                doc=dict(row)
                cur.execute("""UPDATE accise_jobs SET statut='traitement',essais=essais+1,maj=now()
                               WHERE document_id=%s""",(doc['id'],))
            try:
                if doc['essais']>=3:
                    raise files.InvalidFile('Traitement interrompu plusieurs fois. Contrôlez puis relancez.')
                process(crm,conn,doc)
            except Exception as exc:
                conn.rollback()
                message='Traitement interrompu. Vérifiez le stockage ou relancez.'
                if isinstance(exc, OSError) and doc['essais']<2:
                    # A newly written file can be briefly locked by the host.
                    with conn, conn.cursor() as cur:
                        cur.execute("""UPDATE accise_jobs SET statut='attente',maj=now()
                            WHERE document_id=%s AND statut='traitement'""",(doc['id'],))
                    time.sleep(0.25)
                    continue
                if isinstance(exc,files.InvalidFile):
                    message=str(exc)
                elif isinstance(exc,BadZipFile):
                    message='Archive endommagée.'
                elif isinstance(exc,subprocess.TimeoutExpired):
                    message='Délai de lecture dépassé. Scindez le document.'
                else:
                    crm.app.logger.warning('Accise : lecture interrompue (%s)',type(exc).__name__)
                with conn, conn.cursor() as cur:
                    cur.execute("""UPDATE accise_jobs SET statut='erreur',erreur=%s,maj=now()
                                   WHERE document_id=%s AND statut='traitement'""",(message,doc['id']))
                    if cur.rowcount:
                        log(cur,doc,'Erreur de lecture',dict(erreur=message),'Traitement automatique')
    finally:
        conn.rollback()
        with conn, conn.cursor() as cur:
            cur.execute('SELECT pg_advisory_unlock(%s)',(LOCK,))


def start(crm):
    if not crm.app.config.get('ACCISE_ENABLED') or crm.app.testing or not _guard.acquire(False):
        return

    def run():
        try:
            conn=crm._connect_db()
            try:
                drain(crm,conn)
            finally:
                conn.close()
        except Exception:
            crm.app.logger.error('File Accise indisponible. Reprise à la prochaine consultation.')
        finally:
            _guard.release()
    worker = threading.Thread(target=run,name='accise-local',daemon=True)
    worker.start()
    return worker
