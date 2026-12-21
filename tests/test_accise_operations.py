"""Only isolated, synthetic Accise and finance records."""
from datetime import date
from decimal import Decimal
from io import BytesIO
from zipfile import ZipFile
import re

from openpyxl import load_workbook
from test_accise import AcciseDatabase
from migrate_finance import migrate


class Base(AcciseDatabase):
    def setUp(self):
        super().setUp()
        self.create()

    def token(self):
        response = self.get('1/suivi')
        self.assertEqual(response.status_code,200)
        return re.search('name="version" value="(.*?)"',response.get_data(as_text=True))[1]

    def submit(self, action, **fields):
        return self.post('1/suivi',action=action,version=self.token(),date=date.today(),
                         motif='NOTE CONFIDENTIELLE',**fields)


class Operations(Base):
    def test_validated_study_and_revision(self):
        from test_accise_cerfa import fixture
        from accise.database import encoded
        from accise.tax import fingerprint
        self.post('1/exercices',debut='2026-01-01',fin='2026-01-31')
        _,s,_,_ = fixture()
        with self.conn.cursor() as cur:
            cur.execute("""INSERT INTO accise_etudes(dossier_id,exercice_id,auteur,empreinte,moteur,
                      sources,parametres,resultat,simulation) VALUES(1,1,1,%s,'test',%s,%s,%s,false)""",
                      (fingerprint(cur,1),encoded(s['sources']),encoded(s['parametres']),encoded(s['resultat'])))
        self.conn.commit()
        self.submit('remboursement',reference='R',montant='10')
        self.assertIn('145 €', self.get('1/suivi').text)
        with ZipFile(BytesIO(self.submit('export',format='zip',valider='oui',interne='on').data)) as z:
            self.assertTrue(any(n.endswith('Justificatif.pdf') for n in z.namelist()))
            book = load_workbook(BytesIO(z.read('Dossier_CSPE_Client/05_Etats_recapitulatifs/Etats.xlsx')))
            self.assertEqual(book['Consommations et accise']['Q2'].value,145)
        self.post('1/compteurs',etablissement_id=1,reference='00123',pieces='reçues',mwh='123,456')
        self.assertNotIn('145 €',self.get('1/suivi').text)

    def test_denied_and_stale(self):
        token = self.token()
        self.assertEqual(self.submit('export',format='client').status_code,403)
        self.submit('remboursement',reference='A',montant='10')
        self.post('1/suivi',action='remboursement',version=token,date=date.today(),
                  motif='nouveau',reference='B',montant='20')
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_operations'),1)
        for uid,role in [(2,'commercial'),(2,'admin'),(1,'commercial')]:
            self.login(uid,role)
            self.assertEqual(self.get('1/suivi').status_code,403)
            self.assertEqual(self.post('1/suivi',action='export',format='zip',valider='oui').status_code,403)

    def test_follow(self):
        fields = dict(etape='Dossier transmis',demande='150',reference='TEST',canal='Administration',
                      relance=date.today())
        self.submit('suivi',**fields)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_operations'),0)
        self.submit('suivi',atteste='oui',**fields)
        self.assertIn('Usine fictive',self.get('?relances=on').get_data(as_text=True))
        self.submit('remboursement',reference='R1',montant='45')
        self.submit('remboursement',reference='R1',montant='75')
        self.submit('remboursement',reference='R2',montant='25')
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_operations'),3)
        self.submit('remboursement',reference='R1',montant='50',corriger='oui')
        self.assertIn('Usine fictive',self.get('?minimum=75').get_data(as_text=True))
        self.assertNotIn('Usine fictive',self.get('?minimum=76').get_data(as_text=True))

    def test_reports(self):
        from pypdf import PdfReader
        self.post('1/compteurs',etablissement_id=1,reference='00123',pieces='reçues',mwh='123,456')
        self.submit('projection',compteur=1,annee=2027,mwh='100.5',actuel='22',reduit='10',
                    etape='Signature',revue='2027-12-01')
        self.submit('courrier',type='Relance',corps='Document de test')
        self.submit('remboursement',reference='=2+2',montant='45')
        for fmt in ['client','interne','courrier']:
            response = self.submit('export',format=fmt,valider='oui',type='Relance')
            self.assertEqual(response.status_code,200)
            pdf = PdfReader(BytesIO(response.data))
            content = ''.join(p.extract_text() for p in pdf.pages)
            self.assertEqual('NOTE CONFIDENTIELLE' in content, fmt=='interne')
            if fmt=='client':
                self.assertIn('00123',content)
                self.assertIn('1206',content.replace(' ',''))
        book = load_workbook(BytesIO(self.submit('export',format='excel',valider='oui').data))
        self.assertEqual(book['Remboursements']['A2'].data_type,'s')
        self.assertEqual(book['Optimisation']['G2'].value,1206)
        with ZipFile(BytesIO(self.submit('export',format='zip',valider='oui',lettre='Relance').data)) as z:
            self.assertIsNone(z.testzip())
            self.assertEqual(sum(name.endswith('/') for name in z.namelist()),12)
            self.assertFalse(any('INTERNE' in name for name in z.namelist()))
        self.assertEqual(self.submit('export',format='zip',valider='oui',piece=999).status_code,404)


class Billing(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.conn.cursor() as cur:
            cur.execute("""CREATE TABLE revenus(id SERIAL PRIMARY KEY,date DATE,commercial TEXT,
              dossier TEXT,client_id INTEGER,montant DOUBLE PRECISION)""")
        migrate(cls.conn,'Test Admin')

    def test_finance(self):
        with self.conn.cursor() as cur:
            cur.execute("""INSERT INTO finance_profiles(user_id,details) VALUES(1,
                '{"company":"Test","address":"A","siret":"123","vat_regime":"Test",
                  "legal_notes":"Test","vat_rate":"20"}')""")
        self.submit('contrat',mode='both',fixe='20',acquis='oui',taux='12.5',couts='3',tva='20')
        self.submit('remboursement',reference='A',montant='100')
        f = dict(echeance=date.today(),valider='oui',libelle='Conseil')
        response = self.submit('facture',**f)
        self.assertIn('/invoices/',response.location)
        self.submit('facture',**f)
        self.assertEqual(self.scalar('SELECT count(*) FROM finance_invoices'),1)
        self.assertEqual(self.scalar('SELECT total FROM finance_invoices'),Decimal('39'))
        self.assertEqual(self.scalar('SELECT count(*) FROM finance_entries'),0)
        private = self.client.get(response.location)
        self.assertEqual(private.status_code,200)
        self.assertIn('no-store',private.headers['Cache-Control'])
        self.assertNotIn('chat_widget.js',private.text)
        self.assertNotIn('cdn.jsdelivr.net',private.text)
        self.assertEqual(self.client.get(response.location+'?format=pdf').status_code,200)
        self.client.post(response.location+'/issue',data=dict(csrf_token='token'))
        self.assertEqual(self.scalar('SELECT status FROM finance_invoices'),'issued')
        self.client.post(response.location+'/payments',data=dict(csrf_token='token',amount='10',
                         reference='p1',paid_on=date.today()))
        self.assertIn('29 €',self.get('1/suivi').text)
        self.client.post(response.location+'/credit',data=dict(csrf_token='token'))
        self.client.post(response.location.rsplit('/',1)[0]+'/2/issue',data=dict(csrf_token='token'))
        self.assertEqual(self.scalar("SELECT sum(net) FROM finance_invoices WHERE status='issued'"),0)
        new = self.submit('facture',**f)
        self.submit('remboursement',reference='B',montant='20')
        self.client.post(new.location+'/issue',data=dict(csrf_token='token'))
        self.assertEqual(self.scalar('SELECT status FROM finance_invoices WHERE id=3'),'draft')
        self.login(2,'admin')
        self.assertEqual(self.client.get(response.location).status_code,403)
        self.login(1,'commercial')
        self.assertEqual(self.client.get(response.location+'?format=pdf').status_code,403)
