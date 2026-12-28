"""Synthetic document pipeline tests. Never use live S3 or client documents."""
from io import BytesIO
from pathlib import Path
import re
import tempfile
import unittest
import json
import psycopg2
from psycopg2.extras import DictCursor
import local_crm
from unittest.mock import patch, MagicMock
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

from PIL import Image, ImageDraw, ImageFont
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen.canvas import Canvas

from test_accise import AcciseDatabase, crm
from accise import extract, intake, jobs


def archive(items):
    output=BytesIO()
    with ZipFile(output,'w',compression=ZIP_DEFLATED) as z:
        for name,data in items:
            z.writestr(name,data)
    return output.getvalue()


def scan():
    image=Image.new('RGB',(1400,320),'white')
    try:
        font=ImageFont.truetype('arial.ttf',55)
    except OSError:
        font=ImageFont.truetype('DejaVuSans.ttf',55)
    ImageDraw.Draw(image).text((40,90),'FACTURE ELECTRICITE EDF 123456',fill='black',font=font)
    return image


def pdf(scanned=False):
    out=BytesIO()
    canvas=Canvas(out)
    canvas.drawString(40,700,'Facture N° ABC123 - Electricite EDF - Point de livraison')
    if scanned:
        canvas.showPage()
        canvas.drawImage(ImageReader(scan()),40,400,480,120)
    canvas.save()
    return out.getvalue()


class IntakeTests(unittest.TestCase):
    def test_sparse_ocr_only_after_empty_read(self):
        with patch.object(extract,'ocr',side_effect=['','EDF 123456']) as reader:
            image=scan()
            self.assertEqual(extract.read_scan(image),'EDF 123456')
            reader.assert_called_with(image,sparse=True)
        with patch.object(extract,'ocr',return_value='') as reader:
            self.assertEqual(extract.read_scan(Image.new('L',(120,120),'white')),'')
            reader.assert_called_once()

    def test_preview_uses_same_orientation_as_ocr(self):
        image=scan().transpose(Image.Transpose.ROTATE_90)
        metadata=image.getexif()
        metadata[274]=6
        out=BytesIO()
        image.save(out,'JPEG',exif=metadata)
        data=out.getvalue()
        self.assertIn('EDF',jobs.analyze(crm,data,'jpeg')[0]['texte'])
        with Image.open(BytesIO(jobs.analyze(crm,data,'jpeg',preview=1))) as preview:
            self.assertEqual(preview.size,(1400,320))

    def test_archive_safety(self):
        link=ZipInfo('link.pdf')
        link.external_attr=0o120777 << 16
        for name in ('../bad.pdf','/root.pdf','C:/bad.pdf',
                     'bad.exe','x.zip','../nested/t.csv',link):
            with self.subTest(name=name),self.assertRaises(intake.InvalidFile):
                intake.validate(archive([(name,b'data')]),'zip')
        # Windows ZipInfo normalizes backslashes at creation. Use a raw separator in both headers.
        bad_path=archive([('dir/file.pdf',b'data')]).replace(b'dir/file.pdf',b'dir\\file.pdf')
        for data in (b'PK',bad_path,archive([('a.csv',b'x'*1000000)]),
                     archive([('x.csv',b'a'),('X.csv',b'b')])):
            with self.assertRaises(intake.InvalidFile):
                intake.validate(data,'zip')
        with self.assertRaises(intake.InvalidFile):
            intake.validate(b'not a PDF','pdf')

    def test_private_storage(self):
        storage=MagicMock(LOCAL_MODE=False,AWS_BUCKET='synthetic')
        key=intake.store(storage,8,b'hello','csv')
        self.assertRegex(key,r'^accise/8/originaux/[0-9a-f]{32}\.csv$')
        storage.s3_upload_fileobj.assert_called_once()
        storage.s3.get_object.return_value={'Body':BytesIO(b'hello')}
        self.assertEqual(intake.read(storage,dict(cle=key,dossier_id=8,taille=5,
                         sha256=intake.digest(b'hello'))),b'hello')
        with self.assertRaises(intake.InvalidFile):
            intake.read(storage,dict(cle=key,dossier_id=9))

    def test_excel(self):
        from openpyxl import Workbook
        out=BytesIO()
        workbook=Workbook()
        workbook.active.append(['Bilan','2024'])
        workbook.save(out)
        self.assertEqual(intake.validate(out.getvalue(),'xlsx'),0)
        self.assertIn('Bilan',jobs.analyze(crm,out.getvalue(),'xlsx')[0]['texte'])

    def test_pdf_scan_and_images(self):
        pages=jobs.analyze(crm,pdf(True),'pdf')
        self.assertEqual([p['methode'] for p in pages],['pdf','ocr'])
        self.assertIn('123456',pages[1]['texte'])
        for ext in ('jpeg','png'):
            image=BytesIO()
            scan().save(image,ext)
            self.assertIn('EDF',jobs.analyze(crm,image.getvalue(),ext)[0]['texte'])
        with patch.dict(jobs.os.environ,ACCISE_OCR_ENABLED='false'):
            with self.assertRaises(intake.InvalidFile):
                jobs.analyze(crm,pdf(True),'pdf')

    def test_classification(self):
        for source,category in [('Facture de régularisation','regularisation'),('Avoir N° 41','avoir'),
                                ('Liasse fiscale','liasse'),('Facture gaz naturel 530 kWh','inconnu'),
                                ('Attestation fiscale','attestation'),('Compte de résultat','resultat')]:
            self.assertEqual(jobs.classify([dict(texte=source)],'f.pdf')[0]['categorie'],category)


class DocumentTests(AcciseDatabase):
    def setUp(self):
        super().setUp()
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        for p in (patch.object(crm,'LOCAL_UPLOAD_ROOT',root.name),patch.object(crm,'LOCAL_MODE',True)):
            p.start()
            self.addCleanup(p.stop)
        self.create()
        self.base='1/documents'

    def upload(self,*files):
        return self.post(self.base,documents=[(BytesIO(data),name) for name,data in files])

    def test_inline_classification(self):
        self.upload(('site.pdf',pdf()))
        self.assertNotIn('Télécharger le PDF client',self.get(self.base).text)
        jobs.drain(crm,self.conn)
        response=self.post(self.base+'/1',revision=2,action='classer',parcours=1,
                           motif='Contrôle',categorie='facture')
        self.assertIn('/controle/1/1?parcours=1',response.location)
        self.assertEqual(self.scalar('SELECT numero FROM accise_documents'),'ABC123')
        self.assertIn('Valider la ligne',self.client.get(response.location).text)

    def test_partial_read_warns_before_review(self):
        self.upload(('site.pdf',pdf(True)))
        pages=[dict(page=1,methode='pdf',texte='Facture EDF electricite 400 kWh'),
               dict(page=2,methode='ocr',texte='')]
        with patch.object(jobs,'analyze',return_value=pages):
            jobs.drain(crm,self.conn)
        html=self.get(self.base).text
        self.assertIn('OCR · 1 page(s)',html)
        self.assertIn('Sans texte lisible · page(s) 2',html)
        self.assertIn('Page 2 sans texte lisible',self.get('1/controle/1/1?parcours=1').text)
        self.assertFalse(self.scalar('SELECT verifie FROM accise_documents'))
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_controles'),0)

    def test_retry_failed_only_once_in_current_case(self):
        self.upload(('ok.csv',b'Bilan;2025'))
        jobs.drain(crm,self.conn)
        self.upload(('a.csv',b'Bilan;2024'),('b.csv',b'Bilan;2023'))
        with patch.object(jobs,'analyze',side_effect=intake.InvalidFile('Interruption simulée')):
            jobs.drain(crm,self.conn)
        self.assertIn('Relancer les lectures en erreur (2)',self.get(self.base).text)
        self.assertEqual(self.post('999/documents/relancer').status_code,404)
        self.assertEqual(self.get(self.base+'/progression').json['erreurs'],2)
        for _ in range(2):
            self.assertEqual(self.post(self.base+'/relancer').status_code,302)
        self.assertEqual(self.scalar("SELECT count(*) FROM accise_historique WHERE operation='Relancer'"),2)
        self.assertEqual(self.get(self.base+'/progression').json['restant'],2)
        jobs.drain(crm,self.conn)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_extractions'),3)
        self.assertNotIn('Relancer les lectures en erreur',self.get(self.base).text)

    def test_full_workflow(self):
        raw=pdf()
        self.assertEqual(self.upload(('lot.zip',archive([('site/a.pdf',raw),('doublon.pdf',raw)])),
                                     ('compta.csv',b'Bilan;2025')).status_code,302)
        self.assertEqual(self.get(self.base+'/progression').json['restant'],2)
        jobs.drain(crm,self.conn)
        self.assertEqual(self.get(self.base+'/progression').json,dict(total=3,restant=0,erreurs=0,
                         analyses=2,classes=2,verifier=2))
        self.assertEqual(self.scalar('SELECT sum(doublons) FROM accise_jobs'),1)
        self.assertEqual(self.scalar("SELECT numero FROM accise_documents WHERE extension='pdf'"),'ABC123')
        self.assertIn(b'site/a.pdf',self.get(self.base).data)
        page=self.get(self.base+'/3').get_data(as_text=True)
        self.assertIn('Point de livraison',page)
        url=re.search('href="([^"]+/original[?]jeton=[^"]+)"',page)[1]
        result=self.client.get(url)
        self.assertEqual(result.data,raw)
        self.assertIn('no-store',result.headers['Cache-Control'])
        self.assertEqual(self.client.get(url+'x').status_code,403)
        self.post(self.base+'/3',revision=2,action='classer',motif='Contrôle',categorie='facture',
                  fournisseur='EDF',numero='abc123',annee=2025,etablissement_id=1)
        self.assertTrue(self.scalar('SELECT verifie FROM accise_documents WHERE id=3'))
        self.assertEqual(self.client.get(url).status_code,403)
        self.post(self.base+'/3',revision=3,action='remplacer',motif='Nouvelle pièce',
                  fichier=(BytesIO(b'facture electricite edf numero ABC123'),'v2.csv'))
        self.assertEqual(self.scalar('SELECT version FROM accise_documents WHERE precedent_id=3'),2)
        jobs.drain(crm,self.conn)
        self.post(self.base+'/4',revision=2,action='retirer',motif='À écarter')
        self.assertEqual(self.scalar("SELECT count(*) FROM accise_documents WHERE etat='retire'"),1)
        self.assertIn('Versions précédentes',self.get(self.base).get_data(as_text=True))
        self.assertIn('Remplacement',self.get('1').get_data(as_text=True))

    def test_security_and_isolation(self):
        self.upload(('f.csv',b'Bilan;1234'))
        page=self.get(self.base+'/1').get_data(as_text=True)
        url=re.search('href="([^"]+/original[?]jeton=[^"]+)"',page)[1]
        self.assertEqual(self.get('2/documents/1').status_code,404)
        key=self.scalar('SELECT cle FROM accise_documents')
        self.assertEqual(self.client.get('/admin/accise/1/documents/1/original').status_code,403)
        for uid,role in ((2,'commercial'),(2,'admin')):
            self.login(uid,role)
            for path in [self.base,self.base+'/1',self.base+'/progression']:
                self.assertEqual(self.get(path).status_code,403)
            self.assertEqual(self.client.get(url).status_code,403)
            self.assertEqual(self.upload(('x.csv',b'a')).status_code,403)
            self.assertEqual(self.post(self.base+'/1',action='retirer',revision=1,motif='x').status_code,403)
            with crm.app.test_request_context('/'):
                crm.session['user']=dict(id=uid,role=role)
                self.assertFalse(crm.can_access_document_key(key))
        self.assertEqual(self.scalar("SELECT count(*) FROM accise_documents WHERE etat='actif'"),1)

    def test_interruption_and_retry(self):
        self.upload(('lot.zip',archive([(f'{i}.csv',b'test') for i in range(14)])))
        with self.conn,self.conn.cursor() as cur:
            cur.execute("UPDATE accise_jobs SET statut='traitement',essais=1")
        with patch.object(jobs,'analyze',side_effect=intake.InvalidFile('Interruption simulée')):
            jobs.drain(crm,self.conn)
        self.assertEqual(self.scalar('SELECT position_zip FROM accise_jobs WHERE document_id=1'),14)
        self.assertEqual(self.scalar('SELECT doublons FROM accise_jobs WHERE document_id=1'),13)
        self.assertEqual(self.get(self.base+'/progression').json['erreurs'],1)
        self.post(self.base+'/2',action='relancer',revision=1,motif='Reprise')
        jobs.drain(crm,self.conn)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_extractions'),1)

    def test_temporary_file_lock(self):
        self.upload(('lecture.csv',b'Bilan;2025'))
        with patch.object(intake,'read',side_effect=[PermissionError(),b'Bilan;2025']):
            jobs.drain(crm,self.conn)
        self.assertEqual(self.scalar('SELECT essais FROM accise_jobs'),2)
        self.assertEqual(self.scalar('SELECT statut FROM accise_jobs'),'termine')

    def test_background_batch_and_lock(self):
        cfg=json.loads((local_crm.STATE/'settings.json').read_text(encoding='utf8'))
        def connect():
            return psycopg2.connect(host='127.0.0.1', port=cfg['db_port'],user=cfg['db_user'],
                password=cfg['db_password'],dbname=cfg['db_name'],cursor_factory=DictCursor,
                options='-c search_path='+self.schema)
        self.upload(('lot.zip',archive([(f'site-{i}.csv',f'Bilan;{i}'.encode()) for i in range(120)])))
        with patch.object(crm,'_connect_db',side_effect=connect), patch.dict(crm.app.config,TESTING=False), \
                patch.object(jobs,'analyze',return_value=[dict(page=1,texte='Bilan',methode='csv')]):
            with self.conn.cursor() as cur:
                cur.execute('SELECT pg_advisory_lock(%s)',(jobs.LOCK,))
                try:
                    jobs.start(crm).join(10)
                    self.assertEqual(self.scalar('SELECT count(*) FROM accise_documents'),1)
                finally:
                    cur.execute('SELECT pg_advisory_unlock(%s)',(jobs.LOCK,))
            worker=jobs.start(crm)
            worker.join(80)
            self.assertFalse(worker.is_alive())
        with self.conn.cursor() as cur:
            cur.execute('SELECT statut,erreur,count(*),max(position_zip) FROM accise_jobs GROUP BY statut,erreur')
            stats=cur.fetchall()
        self.assertEqual(self.get(self.base+'/progression').json['analyses'],120,stats)
        self.assertEqual(self.scalar("SELECT count(*) FROM accise_jobs WHERE statut='termine'"),121)

    def test_duplicates_and_rejected_batch(self):
        self.upload(('ok.csv',b'hello'),('bad.zip',archive([('../bad.pdf',pdf())])))
        self.assertIn('Fichier n° 2 sur 2',self.get(self.base).text)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_documents'),0)
        self.assertFalse(list(Path(crm.LOCAL_UPLOAD_ROOT).rglob('*')))
        a=b'Facture numero REF001 EDF electricite 35 MWh'
        self.upload(('a.csv',a),('b.csv',a+b' '),('c.csv',a+b' correction'),('d.csv',a))
        jobs.drain(crm,self.conn)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_documents'),3)
        self.assertEqual(self.scalar('SELECT count(DISTINCT empreinte) FROM accise_extractions'),2)
        self.assertEqual(self.get(self.base).get_data(as_text=True).count('Numéro ou texte similaire'),3)
