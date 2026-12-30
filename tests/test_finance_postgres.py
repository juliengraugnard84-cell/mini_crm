"""Integration tests in a disposable schema on the existing loopback PostgreSQL.

Run explicitly: python -m unittest discover -s tests -p test_finance_postgres.py
No existing table or row is modified. Only the unique test schema is dropped.
"""
import os
os.environ['LOCAL_MODE']='1'
import unittest
import uuid
from datetime import date
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import psycopg2
from psycopg2 import sql
from psycopg2.extras import DictCursor,Json
import app as crm
import local_crm
from migrate_finance import migrate
from finance import load_rows
from finance_merge import merge_accounts


class FinancePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=local_crm.STATE/'settings.json'
        if not path.exists():
            raise unittest.SkipTest('Local PostgreSQL configuration unavailable')
        import json
        config=json.loads(path.read_text(encoding='utf-8'))
        try:
            cls.conn=psycopg2.connect(host='127.0.0.1',port=config['db_port'],user=config['db_user'],
                password=config['db_password'],dbname=config['db_name'],cursor_factory=DictCursor,connect_timeout=3)
        except psycopg2.OperationalError:
            raise unittest.SkipTest('Local PostgreSQL unavailable')
        cls.schema='finance_test_'+uuid.uuid4().hex
        with cls.conn.cursor() as cur:
            cur.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(cls.schema)))
            cur.execute(sql.SQL('SET search_path TO {}').format(sql.Identifier(cls.schema)))
            cur.execute('''CREATE TABLE users(id SERIAL PRIMARY KEY,username TEXT UNIQUE,role TEXT,password_hash TEXT);
                CREATE TABLE crm_clients(id SERIAL PRIMARY KEY,name TEXT,commercial TEXT,owner_id INTEGER);
                CREATE TABLE cotations(id SERIAL PRIMARY KEY,is_read INTEGER);
                CREATE TABLE client_updates(id SERIAL PRIMARY KEY,is_read INTEGER);
                CREATE TABLE revenus(id SERIAL PRIMARY KEY,date DATE,commercial TEXT,dossier TEXT,client_id INTEGER,montant DOUBLE PRECISION);
                INSERT INTO users(username,role,password_hash) VALUES('admin','admin','keep'),('Julien','commercial','old'),('Alice','commercial','other');''')
        cls.conn.commit()
        migrate(cls.conn)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls,'conn'):
            cls.conn.rollback()
            with cls.conn.cursor() as cur:
                # Strict generated-name guard before dropping the disposable schema.
                assert cls.schema.startswith('finance_test_') and len(cls.schema)==45
                cur.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(cls.schema)))
            cls.conn.commit()
            cls.conn.close()

    def setUp(self):
        self.conn.rollback()
        with self.conn.cursor() as cur:
            tables=['finance_audit','finance_merges','finance_payments','finance_adjustments','finance_invoice_lines',
                    'finance_invoices','finance_contracts','finance_entries','finance_profiles','revenus','crm_clients']
            cur.execute(sql.SQL('TRUNCATE {} RESTART IDENTITY CASCADE').format(sql.SQL(',').join(map(sql.Identifier,tables))))
            cur.execute("UPDATE users SET role=CASE WHEN id=1 THEN 'admin' ELSE 'commercial' END,commission_rate=30,direct_commission_rate=30")
            cur.execute("INSERT INTO crm_clients(name,commercial,owner_id) VALUES('Client test','Julien',2)")
            cur.execute("INSERT INTO revenus(date,signed_on,commercial,dossier,client_id,montant,commission_rate,aleo_rate,energy_type,supplier_name,revenue_source) VALUES('2026-09-10','2026-09-10','Julien','Client test',1,650,30,70,'gaz','Fournisseur A','ade')")
            details=dict(company='Synergy Test',address='1 rue Test',siret='12345678900011',vat_regime='TVA test',vat_rate='20',legal_notes='Mentions de démonstration',iban='FR TEST',bic='TEST')
            for uid in (1,2,3):
                cur.execute('INSERT INTO finance_profiles(user_id,details) VALUES(%s,%s)',(uid,Json(details)))
            cur.execute('UPDATE finance_settings SET recipient=%s WHERE id=1',(Json(dict(company='ALEO Test',address='2 rue Test')),))
        self.conn.commit()
        self.client=crm.app.test_client()
        self.login(1,'admin','admin')
        self.patches=[patch.object(crm,'get_db',return_value=self.conn),patch.object(crm,'session_user_is_active',return_value=True)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        crm.app.config['TESTING']=True

    def login(self,uid,name,role):
        with self.client.session_transaction() as s:
            s['user']=dict(id=uid,username=name,role=role)
            s['csrf_token']='test'

    def post(self,path,**data):
        return self.client.post('/finance'+path,data=dict(csrf_token='test',**data))

    def create(self,kind='standard',**extra):
        return self.post('/invoices',entry_id='1',kind=kind,issued_on='2026-10-01',due_on='2026-11-05',**extra)

    def scalar(self,query,params=()):
        with self.conn.cursor() as cur:
            cur.execute(query,params)
            return cur.fetchone()[0]

    def test_personal_sales_block_unbilled_admin_entries(self):
        from commissions import insert_revenue
        with self.conn.cursor() as cur:
            insert_revenue(cur,date(2026,9,15),'admin','Personnel',1,Decimal('100'),'direct',
                           signed_on=date(2026,9,15))
            cur.execute('SELECT * FROM finance_settings')
            settings=dict(cur.fetchone())
            rows=load_rows(cur,dict(id=1,role='admin'),{'year':'2026'},settings)
            self.assertEqual([r['amount'] for r in rows if r['category']=='team'],[0,0])
            self.assertEqual([r['amount'] for r in rows if r['category']=='clients'],[195,30])
            self.assertFalse(load_rows(cur,dict(id=1,role='admin'),
                {'year':'2026','category':'team','pending_billing':'1'},settings))
        self.conn.commit()
        self.assertEqual(self.scalar("SELECT amount FROM finance_entries WHERE revenue_id=2 AND category='team'"),0)
        self.post('/invoices',entry_id=2,kind='standard',issued_on='2026-10-01',due_on='2026-11-01')
        self.assertEqual(self.scalar('SELECT count(*) FROM finance_invoices'),0)
        self.assertEqual(self.scalar('SELECT amount FROM finance_entries WHERE id=2'),65)

    def test_exempt_admin_draft_cannot_be_issued(self):
        with self.conn.cursor() as cur:
            cur.execute("UPDATE revenus SET commercial='Alice'")
        self.conn.commit()
        self.post('/invoices',entry_id=2,kind='standard',issued_on='2026-10-01',due_on='2026-11-01')
        with self.conn.cursor() as cur:
            cur.execute("UPDATE revenus SET commercial='admin'")
        self.conn.commit()
        self.post('/invoices/1/issue')
        self.assertEqual(self.scalar('SELECT status FROM finance_invoices'),'draft')
        self.assertEqual(self.scalar('SELECT net FROM finance_invoices'),65)
        self.post('/invoices/1/cancel')
        self.assertEqual(self.scalar('SELECT status FROM finance_invoices'),'cancelled')

    def test_existing_admin_deposit_remains_payable_without_new_balance(self):
        with self.conn.cursor() as cur:
            cur.execute("UPDATE revenus SET commercial='Alice'")
        self.conn.commit()
        self.post('/invoices',entry_id=2,kind='deposit',deposit_amount='20',issued_on='2026-10-01',due_on='2026-11-01')
        self.post('/invoices/1/issue')
        with self.conn.cursor() as cur:
            cur.execute("UPDATE revenus SET commercial='Julien'")
        self.conn.commit()
        self.post('/invoices/1/payments',amount='24',paid_on='2026-10-10',reference='test')
        with self.conn.cursor() as cur:
            cur.execute('SELECT * FROM finance_settings')
            rows=load_rows(cur,dict(id=1,role='admin'),{'year':'2026','category':'team'},dict(cur.fetchone()))
        self.assertEqual((rows[0]['amount'],rows[0]['received'],rows[0]['to_invoice']),(20,20,0))
        self.assertEqual(self.scalar('SELECT total FROM finance_invoices'),24)
        self.assertEqual(self.scalar('SELECT amount FROM finance_payments'),24)

    def test_ca_pdf_direct_split_is_scoped_and_read_only(self):
        from io import BytesIO
        from pypdf import PdfReader
        with self.conn.cursor() as cur:
            cur.execute("""UPDATE revenus SET montant=1968.74,commission_rate=95,aleo_rate=5;
                INSERT INTO revenus(date,signed_on,commercial,dossier,montant,commission_rate,aleo_rate)
                VALUES ('2026-09-11','2026-09-11','Julien','Second',1146.95,95,5),
                       ('2026-09-12','2026-09-12','Alice','Autre',100,95,5)""")
        self.conn.commit()
        path = '/finance/export/pdf?year=2026&month=9'
        def content(query):
            response = self.client.get(path + query)
            return ' '.join(PdfReader(BytesIO(response.data)).pages[0].extract_text().split())
        julien = content('&commercial=Julien')
        self.assertIn('Julien 3 115,69 € 2 959,90 € 155,79 € 0,00 €',julien)
        self.assertNotIn('-155,78',julien)
        self.assertIn('Alice 100,00 € 95,00 € -5,00 € 10,00 €',content(''))
        self.assertIn('155,79',content('&beneficiary=2'))
        self.assertEqual(self.scalar("SELECT sum(amount) FROM finance_entries WHERE category='team'"),Decimal('321.57'))

    def test_ca_pdf_aleo(self):
        from html import unescape
        from io import BytesIO
        import re
        from pypdf import PdfReader
        with self.conn.cursor() as cur:
            cur.execute("UPDATE revenus SET date='2026-12-01',signed_on='2026-12-29'")
        self.conn.commit()
        page = self.client.get('/finance/?year=2026&month=12&beneficiary=&basis=accounting').get_data(as_text=True)
        href = unescape(re.search(r'href="([^"]+)">Exporter PDF',page)[1])
        response = self.client.get(href)
        self.assertIn('aleo-ca-',response.headers['Content-Disposition'])
        pdf = PdfReader(BytesIO(response.data))
        text = ' '.join(p.extract_text() for p in pdf.pages)
        self.assertEqual(pdf.metadata.author,'Aléo Conseils')
        self.assertEqual(text.count('Client test'),1)
        for expected in ('Julien','650,00','195,00','455,00','0,00','Signature','29/12/26','01/02/27','Commission Aléo'):
            self.assertIn(expected,text)
        for unwanted in ('Synergy Group','Filtres :','basis=','2027-02-05'):
            self.assertNotIn(unwanted,text)
        self.login(2,'Julien','admin')
        self.assertEqual(self.client.get(href).status_code,403)
        self.login(2,'Julien','commercial')
        personal = PdfReader(BytesIO(self.client.get(href).data)).pages[0].extract_text()
        self.assertIn('29/12/26',personal)
        self.assertNotIn('Commission Aléo',personal)
        self.assertNotIn('Part admin',personal)

    def test_monthly_report_to_individual_billing(self):
        import re
        from html import unescape
        page = self.client.get('/finance/?year=2026').get_data(as_text=True)
        matrix = page.split('id="ca-by-month">')[1].split('</section>')[0]
        self.assertIn('Julien', matrix)
        self.assertEqual(matrix.count('650,00'), 4)  # signer + total, September + footer
        link = re.search(r'href="([^"]+)">Septembre</a>', matrix)
        month = self.client.get(unescape(link[1])).get_data(as_text=True)
        shares = month.split('id="ca-shares">')[1].split('</section>')[0]
        self.assertIn('195,00', shares)
        action = re.search(r'href="([^"]+)" aria-label="Préparer la facturation de Julien', shares)
        invoice = self.client.get(unescape(action[1])).get_data(as_text=True)
        self.assertIn('195,00', invoice)
        self.assertNotIn('65,00', invoice)

    def test_screens_exports_and_filters(self):
        for path in ('/?year=2026','/?year=2026&view=forecast','/?year=2026&view=billing','/?year=2026&view=team',
                     '/settings','/adjustments','/audit','/export/pdf?year=2026','/export/xlsx?year=2026'):
            with self.subTest(path=path):
                self.assertEqual(self.client.get('/finance'+path).status_code,200)
        self.assertIn(b'195.00',self.client.get('/finance/?year=2026&partner=ade').data)
        self.assertNotIn(b'Client test',self.client.get('/finance/?year=2026&supplier=Other').data)
        self.assertEqual(self.client.get('/finance/?year=oops').status_code,400)

    def test_unified_hub_admin_beneficiary_and_export_scope(self):
        # A non-exempt sale must still contribute to the admin's team commission.
        with self.conn.cursor() as cur:
            cur.execute("INSERT INTO revenus(date,signed_on,commercial,dossier,montant,commission_rate,aleo_rate) VALUES('2026-09-11','2026-09-11','Alice','Autre',650,30,70)")
        self.conn.commit()
        response=self.client.get('/finance/?year=2026&beneficiary=1')
        self.assertEqual(response.status_code,200)
        self.assertIn(b'65.00',response.data)
        self.assertNotIn(b'195.00',response.data)
        self.assertIn(b'Exporter PDF',response.data)
        self.assertIn(b'Exporter Excel',response.data)
        from zipfile import ZipFile
        from io import BytesIO
        export=self.client.get('/finance/export/xlsx?year=2026&beneficiary=1&document=billing')
        self.assertEqual(export.status_code,200)
        with ZipFile(BytesIO(export.data)) as archive:
            sheet=archive.read('xl/worksheets/sheet1.xml').decode('utf-8')
        self.assertIn('Commissions dossiers commerciaux',sheet)
        self.assertNotIn('Dossiers clients',sheet)
        self.assertIn('<v>65.00</v>',sheet)
        self.assertEqual(self.scalar('SELECT count(*) FROM finance_invoices'),0)
        self.login(2,'Julien','commercial')
        response=self.client.get('/finance/?year=2026&beneficiary=1')
        self.assertIn(b'195,00',response.data)
        self.assertNotIn(b'65.00',response.data)

    def test_hub_invoice_tab_and_date_basis(self):
        self.create()
        response=self.client.get('/finance/?year=2026&view=invoices&beneficiary=2')
        self.assertEqual(response.status_code,200)
        self.assertIn(b'Brouillon #1',response.data)
        self.assertIn(b'Commission HT</th>',response.data)
        self.assertNotIn(b'nav-tabs',response.data)
        response=self.client.get('/finance/?year=2026&view=invoices&beneficiary=1')
        self.assertNotIn(b'Brouillon #1',response.data)
        # Billing in October, signature and accounting in September.
        self.assertIn(b'Client test',self.client.get('/finance/?year=2026&month=10&basis=billing').data)
        self.assertNotIn(b'Client test',self.client.get('/finance/?year=2026&month=10&basis=accounting').data)

    def test_simple_billing_action_excludes_reserved_and_keeps_scope(self):
        from urllib.parse import urlparse, parse_qs
        from html.parser import HTMLParser
        class Links(HTMLParser):
            links=[]
            def handle_starttag(self,tag,attrs):
                if tag=='a':
                    self.links.append(dict(attrs).get('href',''))
        page=self.client.get('/finance/?year=2026&month=9&beneficiary=2')
        parser=Links()
        parser.feed(page.get_data(as_text=True))
        action=next(link for link in parser.links if 'pending_billing=1' in link and '/export/' not in link)
        params=parse_qs(urlparse(action).query)
        self.assertEqual(params['beneficiary'],['2'])
        self.assertEqual(params['month'],['9'])
        ready=self.client.get(action)
        self.assertIn(b'finance-select-all',ready.data)
        self.assertIn(b'195,00',ready.data)
        self.assertNotIn(b'65,00',ready.data)
        self.create()
        ready=self.client.get(action)
        self.assertNotIn(b'finance-select-all',ready.data)
        self.assertIn('Aucun montant à facturer',ready.get_data(as_text=True))
        self.assertEqual(self.scalar('SELECT count(*) FROM finance_invoices'),1)

    def test_deposit_balance_partial_payment_and_double_billing(self):
        self.assertIn('/invoices/1',self.create('deposit',deposit_amount='50').location)
        self.post('/invoices/1/issue')
        self.post('/invoices/1/payments',amount='60',paid_on='2026-10-10',reference='bank1')
        self.assertIn('/invoices/2',self.create('balance').location)
        self.assertEqual(self.scalar('SELECT net FROM finance_invoices WHERE id=2'),Decimal('145'))
        self.post('/invoices/2/issue')
        self.post('/invoices/2/payments',amount='60',paid_on='2026-10-11',reference='bank2')
        self.post('/invoices/2/payments',amount='60',paid_on='2026-10-11',reference='bank2')
        self.assertEqual(self.scalar('SELECT count(*) FROM finance_payments'),2)
        self.create()
        self.assertEqual(self.scalar('SELECT count(*) FROM finance_invoices'),2)
        self.assertEqual(self.scalar('SELECT number FROM finance_invoices WHERE id=2'),'F-000002')
        self.assertEqual(self.client.get('/finance/invoices/2?format=pdf').status_code,200)
        with self.conn.cursor() as cur:
            cur.execute('SELECT * FROM finance_settings')
            rows=load_rows(cur,dict(id=1,role='admin'),{'year':'2026'},dict(cur.fetchone()))
        self.assertEqual(rows[0]['received'],Decimal(100))
        self.assertEqual(rows[0]['remaining'],Decimal(95))

    def test_clawback_cancel_disputed_and_original_preserved(self):
        self.post('/adjustments',entry_id=1,kind='clawback',amount='20',status='confirmed',effective_on='2026-10-01',reason='Partiel')
        self.post('/adjustments',entry_id=1,kind='clawback',amount='30',status='disputed',effective_on='2026-11-01',reason='Contestation')
        self.assertEqual(self.scalar('SELECT montant FROM revenus WHERE id=1'),650)
        self.assertEqual(self.scalar('SELECT amount FROM finance_entries WHERE id=1'),195)
        self.post('/adjustments/1',status='cancelled')
        self.assertEqual(self.scalar('SELECT status FROM finance_adjustments WHERE id=1'),'cancelled')
        self.create()
        self.assertEqual(self.scalar('SELECT net FROM finance_invoices WHERE id=1'),195)

    def test_access_csrf_and_no_admin_data(self):
        self.create()
        self.login(3,'Alice','commercial')
        self.assertEqual(self.client.get('/finance/invoices/1').status_code,403)
        self.assertEqual(self.post('/invoices/1/issue').status_code,403)
        self.assertEqual(self.post('/entries/1',amount='1').status_code,403)
        self.assertNotIn(b'Client test',self.client.get('/finance/?year=2026').data)
        self.login(2,'Julien','commercial')
        data=self.client.get('/finance/?year=2026').data
        self.assertNotIn(b'65.00',data)
        self.assertEqual(self.client.post('/finance/invoices/1/issue').status_code,403)

    def test_corrections_audit_and_legacy_consistency(self):
        self.post('/entries/1',amount='200',partner='Partenaire Z',reference='REF',starts_on='2026-10-01',ends_on='2027-10-01')
        self.assertEqual(self.scalar('SELECT amount FROM finance_entries WHERE id=1'),200)
        self.assertEqual(self.scalar('SELECT commission_amount_override FROM revenus WHERE id=1'),200)
        self.assertGreater(self.scalar("SELECT count(*) FROM finance_audit WHERE actor='1:admin' AND entity='revenus'"),0)
        self.create()
        self.post('/entries/1',amount='300')
        self.assertEqual(self.scalar('SELECT amount FROM finance_entries WHERE id=1'),200)

    def test_merge_preserves_admin_password_and_revenues(self):
        with self.conn.cursor() as cur:
            cur.execute("SELECT set_config('crm.actor','test-merge',true)")
            merge_accounts(cur,2,1)
        self.conn.commit()
        self.assertEqual(self.scalar('SELECT password_hash FROM users WHERE id=1'),'keep')
        self.assertEqual(self.scalar('SELECT role FROM users WHERE id=2'),'inactive')
        self.assertEqual(self.scalar('SELECT count(*) FROM revenus'),1)
        self.assertEqual(self.scalar('SELECT owner_id FROM crm_clients WHERE id=1'),1)
        self.assertEqual(self.scalar('SELECT user_id FROM finance_entries WHERE id=1'),1)
        self.assertEqual(self.scalar('SELECT count(*) FROM finance_entries'),2)

    def test_credit_and_immutable_emitted_invoice(self):
        self.create()
        self.post('/invoices/1/issue')
        self.post('/invoices/1/cancel')
        self.assertEqual(self.scalar('SELECT status FROM finance_invoices WHERE id=1'),'issued')
        self.post('/invoices/1/credit')
        self.post('/invoices/1/credit')
        self.assertEqual(self.scalar('SELECT count(*) FROM finance_invoices'),2)
        self.assertEqual(self.scalar('SELECT total FROM finance_invoices WHERE id=2'),Decimal('-234'))


if __name__=='__main__':
    unittest.main()
