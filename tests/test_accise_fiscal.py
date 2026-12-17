"""Synthetic, intentionally arbitrary rates for arithmetic tests only."""
from datetime import date
from decimal import Decimal as D
import re
import unittest
from unittest.mock import patch

from test_accise import AcciseDatabase
from accise import fiscal as f
from accise.controls import context, perimeter
from accise.database import encoded, get_case


def rule():
    return dict(code='TEST',modele='industrie',titre='Fictif',article='Exemple fictif',
        url=f.CIBS,source_delai=f.CLAIM,source_calcul=f.VA,fait='facture',annees='2',
        debut='2023-01-01',fin='2025-12-31',controle='2025-01-01',conditions='Test',
        exceptions='Test',modalites='Test',tarif='1.25',reference='10',seuil='2',plafond='4',
        archive='Jeu fictif',sha256='a'*64,motif='Test local',version='1',statut='verification')


def sample():
    return dict(cloture='2025-06-30',issues=[],criteres={k:'oui' for k in f.CRITERIA},
        confirme=True,simulation=False,mwh='20',supplement='0',
        compta={k:'10000' if k=='A' else '0' for k in f.LEDGER},
        lignes=[dict(regle='TEST',ref='1',siret='12345678900001',pdl='001',debut='2024-12-01',fin='2024-12-31',
                     date='2025-01-03',evenement='',mwh='20',eligible='10',supportee='100',normal='10',
                     facturee='200',avoir='2',deja='3',ajustement='-4')])


class FiscalTests(unittest.TestCase):
    def calc(self,s,**changes):
        return f.compute(s,{'TEST':dict(rule(),**changes)},date(2026,1,1))

    def test_exact_bounds(self):
        x=sample()
        result=self.calc(x)
        self.assertEqual(result['statut'],f.YES)
        self.assertEqual(result['potentiel'],D('78.50'))
        self.assertEqual(result['ratios']['TEST']['ratio'],D(2))
        self.assertEqual(result['lignes'][0]['limite'],'2027-12-31')
        for q in ['19.999999','40']:
            self.assertEqual(self.calc(dict(x,mwh=q))['statut'],f.NO)
        x['compta'].update(B='500',I='100')
        self.assertEqual(self.calc(x)['ratios']['TEST']['va'],D(9600))

    def test_missing_and_negative(self):
        s=sample()
        for v in ['0','-100','']:
            s['compta']['A']=v
            self.assertIsNone(self.calc(s)['potentiel'])
        s=sample()
        s['criteres']['preuves']='inconnu'
        self.assertEqual(self.calc(s)['statut'],f.INCOMPLETE)
        self.assertIsNone(self.calc(s)['potentiel'])
        self.assertEqual(self.calc(dict(sample(),confirme=False))['statut'],f.POSSIBLE)

    def test_time_and_adjustments(self):
        s=sample()
        s['lignes'][0]['date']='2023-01-01'
        self.assertEqual(self.calc(s)['potentiel'],0)
        self.assertEqual(self.calc(s)['prescrit'],D('78.5'))
        self.assertIsNone(self.calc(s,fait='paiement')['potentiel'])
        self.assertIsNone(self.calc(s,fait='manuel')['potentiel'])
        self.assertIsNone(self.calc(s,debut='2024-12-03')['potentiel'])
        s['lignes'][0]['eligible']='21'
        with self.assertRaises(ValueError):
            self.calc(s)

    def test_simulation(self):
        s=sample()
        r=self.calc(dict(s,simulation=True,supplement='5'))
        self.assertIsNone(r['potentiel'])
        self.assertEqual(r['hypothese'],D('78.50'))
        sim=f.scenario(dict(va='10000',volume='19',plus='0,5',repere='10',minimum='2',cible='1',paye='75'))
        self.assertIsNone(sim['solde'])
        self.assertEqual(sim['manque'],D('0.5'))

    def test_exception(self):
        x=sample()
        x['lignes'][0].update(date='2023-01-01',exception='2027-01-15',justification='test')
        self.assertIsNone(self.calc(x)['potentiel'])
        x['lignes'][0]['visa']=True
        r=self.calc(x)
        self.assertEqual(r['potentiel'],D('78.5'))
        self.assertEqual(r['lignes'][0]['limite_initiale'],'2025-12-31')
        self.assertEqual(r['regroupements']['PDL 001'],D('78.50'))

    def test_compare(self):
        candidates={str(i):dict(version=1,definition=dict(rule(),seuil=str(i))) for i in [1,3]}
        comparison=f.compare(sample(),candidates)
        self.assertTrue(comparison['1']['atteint'])
        self.assertFalse(comparison['3']['atteint'])

    def test_definition(self):
        with self.assertRaises(ValueError):
            f.definition(dict(rule(),sha256=''))
        for bad in ['https://www.impots.gouv.fr.evil.invalid/abc','http://www.impots.gouv.fr/abc',
                    'https://www.impots.gouv.fr@evil.invalid/x','javascript:1']:
            with self.assertRaises(ValueError):
                f.definition(dict(rule(),url=bad))
        for bad in ('NaN','1e9','-1','1/3'):
            with self.assertRaises(ValueError):
                f.decimal(bad)
        self.assertTrue(f.definition(rule())['formule'])

    def test_partial_amount(self):
        x=sample()
        x['lignes'][0]['supportee']='200'
        self.assertIsNone(self.calc(x)['potentiel'])


class FiscalDatabase(AcciseDatabase):
    def setUp(self):
        super().setUp()
        self.create()
        self.path='1/fiscalite'
        self.post('1/compteurs',etablissement_id=1,reference='12345678901234',pieces='reçues')
        self.post('1/exercices',debut='2024-12-01',fin='2024-12-31')

    def test_guard(self):
        self.assertEqual(self.get(self.path+'?exercice=999').status_code,404)
        for path in ('referentiel',self.path):
            self.assertEqual(self.client.post('/admin/accise/'+path).status_code,403)
        self.login(2,'admin')
        for path in ('referentiel',self.path):
            self.assertEqual(self.get(path).status_code,403)
            self.assertEqual(self.post(path).status_code,403)

    def test_rules(self):
        self.assertEqual(self.get('referentiel?exemple=0').status_code,200)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_regles'),0)
        self.assertEqual(self.post('referentiel',**dict(rule(),statut='valide',accord='oui')).status_code,422)
        self.assertEqual(self.post('referentiel',**rule()).status_code,302)
        self.assertEqual(self.get('referentiel?code=TEST').status_code,200)
        approved=dict(rule(),version=2,statut='valide',accord='oui')
        self.assertEqual(self.post('referentiel',**dict(approved,tarif='10')).status_code,422)
        self.assertEqual(self.post('referentiel',**approved).status_code,302)
        self.assertEqual(self.post('referentiel',**approved).status_code,409)
        self.assertEqual(self.post('referentiel',**dict(approved,version=3,statut='archive')).status_code,302)
        self.assertIn('Aucune règle validée',self.get(self.path).text)

    def test_free(self):
        page=self.post(self.path,exercice=1,action='hypothese',va='10000',volume='20',plus='0',
                       repere='10',minimum='2',cible='1',paye='75')
        self.assertIn('Solde hypothétique',page.text)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_etudes'),0)

    def test_study(self):
        self.assertEqual(self.post('referentiel',**dict(rule(),code='ETUDE')).status_code,302)
        self.assertEqual(self.post('referentiel',**dict(rule(),code='ETUDE',version=2,statut='valide',accord='oui')).status_code,302)
        with self.conn.cursor() as cur:
            case=get_case(cur,1)
            meters,years=perimeter(cur,1)
            for i,kind,v in [(1,'facture',dict(compteur=1,numero='F1',date='2025-01-03',fournisseur='X',
                                debut='2024-12-01',fin='2024-12-31',reel='20000',base='20',taxe='200',taux='10')),
                             (2,'liasse',dict(exercice=1))]:
                cur.execute("""INSERT INTO accise_documents(dossier_id,auteur,nom,extension,taille,
                    cle,sha256,categorie,verifie) VALUES(1,1,'test','pdf',1,%s,%s,%s,true)""",
                    (str(i),str(i)*64,kind))
                cur.execute("INSERT INTO accise_jobs(document_id,statut) VALUES(%s,'termine')",(i,))
                cur.execute("""INSERT INTO accise_controles(dossier_id,document_id,revision_document,ligne,
                  version,auteur,statut,motif,sources,saisie,contexte,moteur)
                  VALUES(1,%s,1,1,1,1,'valide','test','{}',%s,%s,'test')""",
                  (i,encoded(v),encoded(context(case,v,meters,years))))
        self.conn.commit()
        page=self.get(self.path)
        stamp=re.search('name="empreinte" value="([a-f0-9]+)"',page.text)[1]
        args=dict(exercice=1,action='etude',empreinte=stamp,confirme='oui',motif='essai',
                  **sample()['criteres'],**sample()['compta'])
        args.update({'1_'+k:v for k,v in sample()['lignes'][0].items()})
        args['1_regle']='ETUDE'
        args['1_normal']='10'
        with patch('accise.tax.flash') as notice:
            response=self.post(self.path,**args)
            self.assertEqual(response.status_code,302,notice.call_args)
        self.assertIn('78.50',self.get(self.path).text)
        self.assertEqual(self.get().status_code,200)
        with self.conn.cursor() as cur:
            cur.execute('UPDATE accise_documents SET revision=revision+1')
        self.assertIn('Historique périmé',self.get(self.path).text)
        self.assertEqual(self.post(self.path,**args).status_code,409)
