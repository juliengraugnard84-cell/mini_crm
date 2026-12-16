"""Synthetic data only. Tests have no dependency on remote credentials or S3."""
import json
import os
import unittest
import uuid
from datetime import date, timedelta
from decimal import Decimal
from unittest.mock import patch

import psycopg2
from psycopg2 import sql
from psycopg2.extras import DictCursor

os.environ['LOCAL_MODE'] = '1'
import app as crm
import local_crm
from accise import french
from accise.domain import consumption, urgency
from migrate_accise import migrate


class DomainTests(unittest.TestCase):
    def test_consumption(self):
        self.assertEqual(consumption('1 234,567'),Decimal('1234.567'))
        self.assertEqual(french(Decimal('1234.560000')), '1 234,56')
        for bad in ['NaN', '-1', 'Infinity', '0.0000001', '12 kWh']:
            with self.assertRaises(ValueError):
                consumption(bad)

    def test_alerts(self):
        today = date(2026,1,1)
        for days in (7,15,30,60,90):
            self.assertIn(f'alerte {days} j',urgency(today+timedelta(days=days),today))
        self.assertIsNone(urgency(today+timedelta(days=91),today))
        self.assertIsNone(urgency(None,today))


class AcciseDatabase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = local_crm.STATE/'settings.json'
        if not path.exists():
            raise unittest.SkipTest('PostgreSQL local non configuré')
        cfg = json.loads(path.read_text(encoding='utf8'))
        try:
            cls.conn = psycopg2.connect(host='127.0.0.1', port=cfg['db_port'],user=cfg['db_user'],
                password=cfg['db_password'],dbname=cfg['db_name'],cursor_factory=DictCursor,connect_timeout=3)
        except psycopg2.OperationalError:
            raise unittest.SkipTest('PostgreSQL local indisponible')
        cls.schema = 'test_accise_'+uuid.uuid4().hex
        cls.addClassCleanup(cls.cleanup_schema)
        with cls.conn.cursor() as cur:
            cur.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(cls.schema)))
            cur.execute(sql.SQL('SET search_path TO {}').format(sql.Identifier(cls.schema)))
            cur.execute("""CREATE TABLE users(id SERIAL PRIMARY KEY, username TEXT, role TEXT);
                CREATE TABLE crm_clients(id SERIAL PRIMARY KEY,name TEXT,siret TEXT,address TEXT,
                    phone TEXT,email TEXT,gerant_nom TEXT);
                CREATE TABLE cotations(is_read INTEGER);
                CREATE TABLE client_updates(is_read INTEGER);
                INSERT INTO users(username,role) VALUES ('Test Admin','admin'),('Test Vente','commercial');
                INSERT INTO crm_clients(name,siret) VALUES ('Fiche source','12345678900001'),
                    ('Autre établissement','12345678900002'),('Autre société','98765432100001');""")
        migrate(cls.conn)
        migrate(cls.conn)

    @classmethod
    def cleanup_schema(cls):
        cls.conn.rollback()
        if cls.schema.startswith('test_accise_') and len(cls.schema)==44:
            with cls.conn.cursor() as cur:
                cur.execute(sql.SQL('DROP SCHEMA IF EXISTS {} CASCADE').format(sql.Identifier(cls.schema)))
            cls.conn.commit()
        cls.conn.close()

    def setUp(self):
        self.conn.rollback()
        with self.conn.cursor() as cur:
            cur.execute('TRUNCATE accise_dossiers RESTART IDENTITY CASCADE')
        self.conn.commit()
        for p in (patch.object(crm,'get_db',return_value=self.conn),
                  patch.dict(crm.app.config,ACCISE_ENABLED=True,TESTING=True),
                  patch.object(crm,'CSPE_SCHEMA_READY',False)):
            p.start()
            self.addCleanup(p.stop)
        self.client=crm.app.test_client()
        self.login(1,'admin')
        self.data=dict(entreprise='Usine fictive',siren='123456789',client_id='1',
                       siret='12345678900001',ouverture='2026-04-15',secteur='Textile',siege='Adresse fictive')

    def login(self,uid,role):
        with self.client.session_transaction() as s:
            s['user']=dict(id=uid,role=role,username='Test')
            s['csrf_token']='token'

    def get(self,path=''):
        return self.client.get('/admin/accise/'+path)

    def scalar(self,query):
        with self.conn.cursor() as cur:
            cur.execute(query)
            return cur.fetchone()[0]

    def post(self,path,**data):
        if path.startswith('1/') and 'revision' not in data:
            data['revision']=self.scalar('SELECT revision FROM accise_dossiers WHERE id=1')
        return self.client.post('/admin/accise/'+path,data=dict(csrf_token='token',**data))

    def create(self):
        result=self.post('nouveau',**self.data)
        self.assertEqual(result.status_code,302)
        self.assertTrue(result.location.endswith('/1'))

class AcciseTests(AcciseDatabase):
    def test_admin_only_every_route(self):
        self.create()
        for uid,role in [(2,'commercial'),(2,'admin'),(1,'commercial')]:
            self.login(uid,role)
            for path in ['', 'nouveau','1','1/modifier']:
                self.assertEqual(self.get(path).status_code,403)
            for path in ['nouveau','1/modifier','1/clients','1/etablissements','1/compteurs','1/exercices','1/contrats']:
                self.assertEqual(self.post(path,revision=1).status_code,403)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_historique'),1)
        with crm.app.test_request_context('/'):
            html=crm.app.jinja_env.get_template('navigation.html').render(
                current_user=dict(role='commercial'),available_endpoints=[])
            self.assertNotIn('/admin/accise',html)
        self.assertEqual(crm.app.test_client().get('/admin/accise/').status_code,403)

    def test_csrf_and_disabled(self):
        self.assertEqual(self.client.post('/admin/accise/nouveau',data=self.data).status_code,403)
        crm.app.config['ACCISE_ENABLED']=False
        self.assertEqual(self.get().status_code,404)
        self.assertEqual(self.post('nouveau',**self.data).status_code,404)

    def test_crm_snapshot_and_link(self):
        self.assertIn('CSPE / Accise électricité', self.get().get_data(as_text=True))
        for query in ('123456789','12345678900001','Fiche'):
            self.assertIn(b'Fiche source',self.get('nouveau?q='+query).data)
        self.assertIn(b'12345678900001',self.get('nouveau?client=1').data)
        self.create()
        self.post('1/clients',client_id='2',motif='Second site')
        self.post('1/clients',client_id='3',motif='Erreur')
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_clients'),2)
        self.assertEqual(self.scalar('SELECT name FROM crm_clients WHERE id=1'),'Fiche source')
        self.assertEqual(self.post('nouveau',**self.data).status_code,422)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_dossiers'),1)
        self.assertEqual(self.get('1/modifier').status_code,200)
        self.assertEqual(self.get('1').headers['Cache-Control'],'private, no-store')

    def test_multisite_and_timeline(self):
        self.create()
        self.post('1/etablissements',siret='12345678900002',nom='Annexe',adresse='Rue test')
        meter=dict(reference='00123',pieces='reçues',mwh='123,456')
        self.post('1/compteurs',etablissement_id=2,**meter)
        self.post('1/compteurs',etablissement_id=1,**meter)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_compteurs'),1)
        self.assertEqual(self.scalar('SELECT mwh FROM accise_compteurs'),Decimal('123.456'))
        self.post('1/contrats',compteur_id=1,fournisseur='A',titulaire='Client',debut='2025-01-01',fin='2025-06-30')
        self.post('1/contrats',compteur_id=1,fournisseur='B',titulaire='Client',debut='2025-06-30')
        self.post('1/contrats',compteur_id=1,fournisseur='B',titulaire='Client',debut='2025-07-01')
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_contrats'),2)
        self.post('1/exercices',debut='2025-05-01',fin='2026-04-30')
        self.post('1/exercices',debut='2026-01-01',fin='2026-12-31')
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_exercices'),1)
        self.assertIn(b'123,456 MWh',self.get('1').data)
        self.assertIn(b'Usine fictive',self.get('?annee=2025&secteur=textile&q=12345678900002').data)
        self.assertNotIn(b'Usine fictive',self.get('?annee=2024').data)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_historique'),6)

    def test_audit_and_stale_changes(self):
        self.create()
        data=dict(self.data,limite=date.today().isoformat(),statut='attente',motif='Correction')
        self.assertEqual(self.post('1/modifier',**data).status_code,422)
        self.post('1/modifier',source_limite='Lettre fictive',**data)
        self.assertIn(b'J-0',self.get().data)
        self.assertEqual(self.post('1/modifier',revision=2,**self.data).status_code,422)
        self.assertEqual(self.scalar('SELECT statut FROM accise_dossiers'),'attente')
        self.assertEqual(self.scalar("SELECT avant->>'statut' FROM accise_historique ORDER BY id DESC LIMIT 1"),'nouveau')
        self.post('1/etablissements',id=1,nom='Usine corrigée',siret=self.data['siret'],adresse='Rue test',motif='Correction')
        self.assertEqual(self.scalar('SELECT nom FROM accise_etablissements'),'Usine corrigée')

    def test_isolation(self):
        self.create()
        self.post('nouveau',entreprise='Indépendant',ouverture='2026-01-01')
        self.assertEqual(self.post('2/compteurs',revision=2,etablissement_id=1,reference='42',pieces='reçues').status_code,404)
        self.conn.rollback()
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_compteurs'),0)
