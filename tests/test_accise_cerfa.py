"""Only blank DGFiP originals and synthetic business inputs."""
import copy
from io import BytesIO
from pathlib import Path
import unittest
from datetime import date
from zipfile import ZipFile

import local_crm
from test_accise import AcciseDatabase
from accise import cerfa_pdf as pdf, declarations as dec, tax
from accise.database import encoded


def fixture():
    s=dict(id=1,debut=date(2026,1,1),fin=date(2026,1,31),simulation=False,parametres=dict(compta=dict(A='11000',B='1000',C='0',D='0',E='0',F='0',G='0',I='0')),sources=dict(invoices=[dict(controle=1)],regles={'REG':dict(definition=dict(modele='industrie'))}),resultat=dict(statut='\u00c9ligibilit\u00e9 d\u00e9montr\u00e9e',potentiel='145',mwh='10',ratios={'REG':dict(va='10000',ratio='2.25')},lignes=[dict(ref='Test',controle=1,pdl='00000000000001',siret='12345678900001',debut='2026-01-01',fin='2026-01-31',limite='2099-12-31',expire=False,regle='REG',eligible='10',mwh='10',supportee='200',facturee='200',solde='145',du='55',tarif='5.5',avoir='0',deja='0',ajustement='0')]))
    case=dict(entreprise='Usine fictive',siren='123456789')
    form={'0_code':'E23','0_zd1':'0','0_zp1':'0', 'adresse':'1 rue Test','naf':'1234A','representant':'Test fictif','origine':'1329-DEF',**{'0_'+k:'987654321' if k.startswith('siren') else 'Test' for k in dec.PROVIDER}}
    sites={'12345678900001':dict(nom='Site',adresse='2 rue Test')}
    s['sources']['regles']['REG']['definition']['seuil']='0.5'
    form['0_usage_actuel']='oui'
    return case,s,form,sites


def original(m):
    path=local_crm.STATE/'qa'/Path(m['url']).name
    if not path.exists():
        raise unittest.SkipTest('Télécharger les quatre originaux DGFiP pour la recette PDF.')
    raw=path.read_bytes()
    assert pdf.digest(raw)==m['digest']
    return raw


class FormValues(unittest.TestCase):
    def test_incomplete(self):
        c,s,f,sites=fixture()
        for change in (dict(simulation=True),dict(resultat=dict(s['resultat'],potentiel=None))):
            with self.assertRaises(ValueError):
                dec.prepare(c,dict(s,**change),f,pdf.TYPES,sites)
        for k in ('adresse','0_zp1','0_code','origine','0_contrat'):
            with self.assertRaises(ValueError):
                dec.prepare(c,s,dict(f,**{k:''}),pdf.TYPES,sites)
        for k,v in [('eligible','2'),('avoir','1'),('limite','2020-12-01'),('deja','3'),('solde','500')]:
            changed=copy.deepcopy(s)
            changed['resultat']['lignes'][0][k]=v
            with self.assertRaises(ValueError):
                dec.prepare(c,changed,f,pdf.TYPES,sites)

    def test_two_meters(self):
        c,s,f,sites=fixture()
        r=s['resultat']
        r['lignes'].append(dict(r['lignes'][0],pdl='00000000000002',controle=2))
        r.update(mwh='20',potentiel='290')
        s['sources']['invoices'].append(dict(controle=2))
        f.update({k.replace('0_','1_'):v for k,v in f.items() if k.startswith('0_')})
        info=dec.prepare(c,s,f,pdf.TYPES,sites)
        self.assertEqual(len(list(dec.outputs(info,pdf.TYPES['ERA']))),2)
        tic=list(dec.outputs(info,pdf.TYPES['TIC']))[0][1]
        self.assertEqual(tic['b16'],'-290')
        self.assertEqual(tic['b2'],'00000000000002')
        self.assertEqual(tic['a8'],'20')
        pdf.fill(original(pdf.TYPES['TIC']),pdf.TYPES['TIC'],tic)

    def test_four_originals(self):
        c,s,f,sites=fixture()
        info=dec.prepare(c,s,f,pdf.TYPES,sites)
        for kind,m in pdf.TYPES.items():
            raw=original(m)
            values=list(dec.outputs(info,m))[0][1]
            out=pdf.fill(raw,m,values)
            fields=pdf.PdfReader(BytesIO(out)).get_fields()
            self.assertEqual(fields[m['fields']['siren']]['/V'],c['siren'])
            self.assertFalse(any(k in values for k in (['a20','a21','a22','cac24','cac25'] if kind=='ATT' else [])))
            if kind=='VA':
                self.assertEqual(fields['a14']['/V'],'10000')
                self.assertFalse(set(values)&{'cac2','cac3','b1','b2'})
            with self.assertRaises(ValueError):
                pdf.fill(raw+b' ',m,values)


class Workflow(AcciseDatabase):
    def setUp(self):
        super().setUp()
        self.create()
        self.post('1/exercices',debut='2026-01-01',fin='2026-01-31')
        self.path='1/cerfa'
        self.file='1/cerfa/1/1'

    def test_security(self):
        for path in ('modeles',self.path):
            self.assertEqual(self.client.post('/admin/accise/'+path).status_code,403)
        self.login(2,'admin')
        for path in ('modeles','modeles/1/original',self.path,self.file):
            self.assertEqual(self.get(path).status_code,403)
        for path in ('modeles',self.path):
            self.assertEqual(self.post(path).status_code,403)

    def test_workflow(self):
        c,s,f,sites=fixture()
        m=pdf.TYPES['TIC']
        self.assertEqual(self.get(self.path).status_code,200)
        with self.conn.cursor() as cur:
            self.assertTrue(pdf.register(cur,m,original(m)))
            self.assertFalse(pdf.register(cur,m,original(m)))
            cur.execute("""INSERT INTO accise_etudes(dossier_id,exercice_id,auteur,empreinte,moteur,
                      sources,parametres,resultat,simulation) VALUES(1,1,1,%s,'test',%s,%s,%s,false)""",
                      (tax.fingerprint(cur,1),encoded(s['sources']),encoded(s['parametres']),encoded(s['resultat'])))
        self.conn.commit()
        self.assertEqual(self.get('modeles').status_code,200)
        self.assertEqual(self.get('modeles/1/original').data,original(m))
        approval=dict(id=1,revue=0,debut='2026-01-01',fin='2026-12-31',regimes='industrie',
                      motif='test',decision='valider')
        self.assertEqual(self.post('modeles',**approval).status_code,422)
        self.assertEqual(self.post('modeles',**approval,visa='oui').status_code,302)
        self.assertIn('3310-TIC',self.get(self.path).text)
        inputs=dict(f,etude=1,precedent=0,motif='test',modele_TIC=1,revue_1=1,fiche='on')
        self.assertEqual(self.post(self.path,**inputs).status_code,302)
        self.assertIn('Fiche-teledeclaration',self.get(self.path).text)
        self.assertEqual(self.get(self.file).status_code,403)
        self.assertEqual(self.get(self.file+'?page=1').mimetype,'image/png')
        self.assertEqual(self.get('2/cerfa/1/1').status_code,404)
        self.assertEqual(self.post(self.path,**inputs).status_code,409)
        args=dict(etude=1,precedent=1,motif='test',action='valider')
        self.assertEqual(self.post(self.path,**args).status_code,422)
        self.assertEqual(self.post(self.path,**args,visa='oui').status_code,302)
        self.assertEqual(self.get(self.file).status_code,409)
        z=self.get('1/cerfa/2/0')
        self.assertEqual(z.status_code,200)
        with ZipFile(BytesIO(z.data)) as archive:
            self.assertEqual(len(archive.namelist()),2)
        self.assertEqual(self.get('1/cerfa/2/1').mimetype,'application/pdf')
        import re
        token = re.search('name="version" value="(.*?)"',self.get('1/suivi').text)[1]
        package = self.post('1/suivi',action='export',format='zip',cerfa='on',valider='oui',version=token)
        with ZipFile(BytesIO(package.data)) as archive:
            self.assertTrue(any('/03_Formulaires_CERFA/Formulaire-' in n for n in archive.namelist()))
            self.assertTrue(any('/10_Instructions_teledeclaration/Formulaire-' in n for n in archive.namelist()))
        self.assertEqual(self.post('modeles',**dict(approval,decision='suspendre',revue=1)).status_code,302)
        package = self.post('1/suivi',action='export',format='zip',cerfa='on',valider='oui',version=token)
        self.assertEqual(package.status_code,302)
        self.assertEqual(self.get('1/cerfa/2/1').status_code,409)
