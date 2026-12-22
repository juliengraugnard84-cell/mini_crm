"""Acceptance checks use only the generated loopback schema, never public data."""
import os
import re
import subprocess
import time
from unittest.mock import Mock
from unittest.mock import patch
from unittest import TestCase

from flask import url_for
from psycopg2 import sql

from test_accise import AcciseDatabase, crm, local_crm, migrate
from accise import operations, fiscal
from test_accise_fiscal import sample, rule
from datetime import date


class Deployment(TestCase):
    def test_isolated_render_activation(self):
        from accise import enabled_by_environment, jobs
        with patch.dict(os.environ,{},clear=True):
            self.assertFalse(enabled_by_environment())
            os.environ['RENDER_EXTERNAL_HOSTNAME']='preview.onrender.com'
            self.assertFalse(enabled_by_environment())
            os.environ['RENDER_EXTERNAL_HOSTNAME']='mini-crm-6fed.onrender.com'
            self.assertTrue(enabled_by_environment())
            with patch.object(jobs.subprocess,'run') as run:
                run.return_value=Mock(returncode=0,stdout=b'{"pages":[]}')
                jobs.analyze(Mock(LOCAL_MODE=False,app=crm.app),b'fake','png')
                env=run.call_args.kwargs['env']
                self.assertEqual(env['ACCISE_OCR_ENGINE'],'tesserocr')
                self.assertEqual(env['ACCISE_OCR_ENABLED'],'1')
                from pathlib import Path
                from hashlib import sha256
                data=(Path(env['ACCISE_TESSDATA'])/'fra.traineddata').read_bytes()
                self.assertEqual(sha256(data).hexdigest(),'ced037562e8c80c13122dece28dd477d399af80911a28791a66a63ac1e3445ca')
            os.environ['ACCISE_ENABLED']='0'
            self.assertFalse(enabled_by_environment())


class Acceptance(AcciseDatabase):
    def test_route_matrix(self):
        with crm.app.test_request_context('/'):
            routes = [(url_for(r.endpoint, **{k:1 for k in r.arguments}), method)
                      for r in crm.app.url_map.iter_rules() if r.endpoint.startswith('accise.')
                      for method in sorted(r.methods & {'GET','POST'})]
        self.assertGreater(len(routes),20)
        print('Accise GET/POST:',len(routes))
        for uid,role in [(2,'commercial'), (2,'admin')]:
            self.login(uid,role)
            for path,method in routes:
                with self.subTest(path=path,method=method,role=role):
                    response = self.client.open(path,method=method,data={'csrf_token':'token'})
                    self.assertEqual(response.status_code,403)
                    self.assertIn('no-store',response.headers['Cache-Control'])
        self.login(1,'admin')
        for path,method in routes:
            if method=='POST':
                self.assertEqual(self.client.post(path).status_code,403,path)
        crm.app.config['ACCISE_ENABLED']=False
        for path,method in routes:
            self.assertEqual(self.client.open(path,method=method,data={'csrf_token':'token'}).status_code,404,path)

    def test_private_search(self):
        self.create()
        for path,term,expected in [('nouveau','123456789','Fiche source'),('','Usine','Usine fictive')]:
            result = self.post(path,action='recherche',q=term)
            self.assertEqual(result.status_code,200)
            self.assertIn(expected,result.text)
            self.assertNotIn(term,result.request.url)
            self.assertIn('no-store',result.headers['Cache-Control'])
            self.assertEqual(result.headers['Referrer-Policy'],'no-referrer')
            self.assertIn("frame-ancestors 'none'",result.headers['Content-Security-Policy'])
            for dependency in ('cdn.jsdelivr.net','chat_widget.js','duplicate_alerts.js'):
                self.assertNotIn(dependency,result.text)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_dossiers'),1)

    def test_dashboard_batch(self):
        with self.conn.cursor() as cur:
            cur.execute("""INSERT INTO accise_dossiers(entreprise,ouverture,cree_par)
                           SELECT 'Test '||n,current_date,1 FROM generate_series(1,500) n;
                           INSERT INTO accise_operations(dossier_id,auteur,jour,nature,motif,details)
                           SELECT id,1,current_date,'remboursement','test',
                           jsonb_build_object('reference',n,'montant','1.25')
                           FROM accise_dossiers CROSS JOIN generate_series(1,4) n""")
            calls = []
            for n in (1,500):
                rows = [dict(id=i,statut='nouveau') for i in range(1,n+1)]
                counter = Mock(wraps=cur)
                start = time.perf_counter()
                totals = operations.dashboard(counter,rows,{})
                elapsed = time.perf_counter()-start
                calls.append(counter.execute.call_count)
                print(f'Accise {n} dossiers, {calls[-1]} requêtes, {elapsed:.3f} s')
                self.assertEqual(totals['received'],n*5)
            self.assertEqual(calls[0],calls[1])
            self.assertLessEqual(calls[-1],5)
            start = time.perf_counter()
            response = self.get()
            self.assertEqual(response.status_code,200)
            self.assertIn('Test 500',response.text)
            print(f'Accise rendu Flask 500 dossiers {time.perf_counter()-start:.3f} s')

    def test_restore_and_reapply(self):
        self.create()
        self.post('1/compteurs',etablissement_id=1,reference='00123',pieces='reçues',mwh='123,456')
        self.assertRegex(self.schema,r'^test_accise_[0-9a-f]{32}$')
        cfg = local_crm.load_config()
        pg = local_crm.postgres_bin()
        dump = subprocess.run([str(pg/'pg_dump.exe'),'-h','127.0.0.1','-p',str(cfg['db_port']),
            '-U',cfg['db_user'],'-d',cfg['db_name'],'-n',self.schema,'--inserts','-Fc','-E','UTF8'],
            env=dict(os.environ,PGPASSWORD=cfg['db_password']),capture_output=True,check=True,timeout=60)
        restored = subprocess.run([str(pg/'pg_restore.exe'),'--no-owner','--no-acl','-f','-'],
            input=dump.stdout,capture_output=True,check=True,timeout=60)
        # Rehearse namespace switch and restore in a rollback-only transaction.
        script = re.sub(r'(?m)^\\(?:un)?restrict .*$','',restored.stdout.decode('utf8'))
        self.assertIn('CREATE SCHEMA '+self.schema+';',script)
        self.assertNotIn('CREATE SCHEMA public;',script)
        try:
            with self.conn.cursor() as cur:
                cur.execute(sql.SQL('ALTER SCHEMA {} RENAME TO {}').format(
                    sql.Identifier(self.schema),sql.Identifier(self.schema+'_before')))
                cur.execute(script)
                cur.execute(sql.SQL('SET LOCAL search_path TO {}').format(sql.Identifier(self.schema)))
                self.assertEqual(self.scalar('SELECT current_schema()'),self.schema)
                self.assertEqual(self.scalar('SELECT mwh::text FROM accise_compteurs'),'123.456000')
                self.assertEqual(self.scalar("""SELECT count(*) FROM pg_tables WHERE schemaname=current_schema()
                                                AND left(tablename,7)='accise_'"""),20)
                self.assertEqual(self.scalar('SELECT count(*) FROM accise_clients'),1)
        finally:
            self.conn.rollback()
        migrate(self.conn)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_compteurs'),1)
        self.assertEqual(self.get('1/suivi').status_code,200)

    def test_reduced_tariff_already_applied(self):
        inputs = sample()
        inputs['lignes'][0].update(supportee='12.50',avoir='0',deja='0',ajustement='0')
        result = fiscal.compute(inputs,{'TEST':rule()},date(2026,1,1))
        self.assertEqual(result['potentiel'],0)
        inputs['lignes'][0]['supportee']='12.49'
        self.assertIsNone(fiscal.compute(inputs,{'TEST':rule()},date(2026,1,1))['potentiel'])
