"""Synthetic fixtures only. Uses the isolated PostgreSQL schema from phase 1."""
from datetime import date
from io import BytesIO
import re
import tempfile
import unittest
from unittest.mock import patch

from test_accise import AcciseDatabase, crm
from test_accise_documents import pdf
from accise import jobs
from accise.analysis import extract, normalize
from accise.reconcile import reconcile


def parse(source, accounting=False):
    return extract([dict(page=2, methode='pdf', texte=source)],accounting)


class AnalysisTests(unittest.TestCase):
    def test_supplier_and_ocr(self):
        for supplier in jobs.SUPPLIERS:
            pages=[dict(page=3,methode='ocr',texte=supplier+'\nConsommation réelle 340 kWh')]
            fields,_=extract(pages)
            self.assertTrue(fields['reel']['weak'])
            self.assertEqual(fields['fournisseur']['value'],supplier)
            self.assertEqual(fields['reel']['raw'],'Consommation réelle 340 kWh')

    def test_energy(self):
        self.assertEqual(jobs.classify([dict(texte='Facture EDF 2052 kWh')],'test.pdf')[0]['categorie'],'facture')
        found, warnings = parse("""EDF
Facture n° A122
Date de facture : 23/03/2026
Période du 01/01/2026 au 31/01/2026
PRM : 12345678901234
Consommation réelle 1,5 MWh
Consommation estimée 200 kWh
Accise sur l'électricité 1500 kWh 0,021 €/kWh 31,50 €
CTA 15 €
Total TTC 4 200,50 €""")
        self.assertFalse(warnings)
        self.assertEqual(found['taxe']['page'],2)
        for k,v in dict(fournisseur='EDF',numero='A122',debut='2026-01-01',fin='2026-01-31',
                date='2026-03-23',pdl='12345678901234',reel='1500.0',estime='200',
                base='1.5',taux='21.000',taxe='31.50',ttc='4200.50').items():
            self.assertEqual(found[k]['value'],v)

    def test_mixed(self):
        for label in ('CTA','TVA','TURPE','CEE','TICGN','Accise sur le gaz','TCCFE','CSPE et TVA'):
            self.assertNotIn('taxe',parse(label+' 500 €')[0])
        for label in ('CSPE','TICFE'):
            self.assertEqual(parse(label+' 4 €')[0]['taxe']['value'],'4')
        data,warnings = parse('Consommation 1 MWh\nConsommation 2 MWh')
        self.assertTrue(warnings)
        self.assertNotIn('reel',data)
        self.assertTrue(data['estime']['weak'])
        for bad in ('NaN','1e9','十二','1.2.3'):
            with self.assertRaises(ValueError):
                normalize('base',bad)

    def test_accounts(self):
        self.assertEqual(jobs.classify([dict(texte='Cerfa DGFiP 2052-SD')],'test.pdf')[0]['categorie'],'liasse')
        self.assertNotIn('FL',parse("FL 1500\t2450",True)[0])
        data,_ = parse("DGFiP 2052-SD\nChiffre d’affaires net FL 42 100\nFM (350)\nValeur ajoutée CVAE 987",True)
        self.assertEqual(data['FL']['value'],'42100')
        self.assertEqual(data['FM 222']['value'],'-350')
        self.assertEqual(data['serie']['value'],'2050')
        data,_ = parse("2033-B-SD\n214 43 000\nCharges externes 242 1234\nAutres produits 230 19",True)
        self.assertEqual(data['FF 214']['value'],'43000')
        self.assertEqual(data['FW 242']['value'],'1234')
        self.assertEqual(data['FQ 230']['value'],'19')

    def test_preview(self):
        with patch.object(crm,'LOCAL_MODE',True):
            self.assertTrue(jobs.analyze(crm,pdf(),'pdf',preview=1).startswith(b'\x89PNG'))

    def test_consolidation(self):
        m = dict(id=1,reference='A',site='Site',siret='01',debut=None,fin=None)
        year = dict(id=1,debut=date(2025,4,1),fin=date(2026,3,31))
        v = dict(compteur=1,reel='30',debut='2025-12-31',fin='2026-01-02',numero='AB',
                 fournisseur='EDF',base='1',taux='2',taxe='7')
        a = dict(id=1,ligne=1,saisie=v,statut='valide',compta=False,categorie='facture')
        report = reconcile([a],[m],[year])
        totals = dict(report['totals'])
        self.assertEqual(totals['Mois','2025-12'],[0,10])
        self.assertEqual(totals['Année','2026'],[0,20])
        self.assertEqual(totals['Compteur','A'],[30,0])
        self.assertEqual(totals['Exercice','2025-04-01 → 2026-03-31'],[30,0])
        self.assertEqual(report['gaps'][1],('A',date(2026,1,3),date(2026,3,31)))
        self.assertIn('Écart',' '.join(report['alerts']))
        for kind in ('avoir','regularisation'):
            self.assertFalse(reconcile([dict(a,categorie=kind)],[m],[year])['totals'])
        reading = reconcile([dict(a,categorie='releve')],[m],[year])
        self.assertEqual(reading['gaps'],[('A',year['debut'],year['fin'])])
        conflict = reconcile([a,dict(a,id=2)],[m],[year])
        self.assertFalse(conflict['totals'])
        self.assertIn('Chevauchement',' '.join(conflict['alerts']))
        self.assertIn('Doublon',' '.join(conflict['alerts']))


class ControlTests(AcciseDatabase):
    def setUp(self):
        super().setUp()
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        for p in (patch.object(crm,'LOCAL_UPLOAD_ROOT',root.name),patch.object(crm,'LOCAL_MODE',True)):
            p.start()
            self.addCleanup(p.stop)
        self.create()
        self.post('1/compteurs',etablissement_id=1,reference='12345678901234',pieces='reçues')
        self.post('1/exercices',debut='2025-01-01',fin='2025-12-31')
        self.post('1/documents',documents=[(BytesIO(pdf()),'facture.pdf')])
        jobs.drain(crm,self.conn)
        with self.conn.cursor() as cur:
            cur.execute("UPDATE accise_documents SET verifie=true,categorie='facture'")
        self.conn.commit()
        self.path='1/controle/1/1'
        self.form=dict(numero='A123',date='2025-01-31',debut='2025-01-01',fin='2025-01-31',
                       reel='123,4',fournisseur='EDF',pdl='12345678901234')
        self.form.update({'page_'+k:'1' for k in self.form})
        self.form.update(compteur=1,motif='Relecture',confirmation=1,version=1,statut='valide',
                         piece=self.scalar('SELECT revision FROM accise_documents WHERE id=1'))

    def test_guard(self):
        self.assertEqual(self.get('2/controle/1/1').status_code,404)
        self.assertIn(self.client.post('/admin/accise/'+self.path,data=self.form).status_code,(400,403))
        self.assertEqual(self.get('1/controle/1/2').status_code,404)
        self.assertEqual(self.post(self.path,**dict(self.form,compteur=899)).status_code,404)
        for role in ('commercial','admin'):
            self.login(2,role)
            for path in ('1/controle',self.path):
                self.assertEqual(self.get(path).status_code,403)
            self.assertEqual(self.post(self.path,**self.form).status_code,403)

    def test_single_page(self):
        screen = self.get('1/documents')
        self.assertIn('Télécharger le PDF client',screen.text)
        self.assertIn('parcours=1',screen.text)
        panel = self.get(self.path+'?parcours=1')
        self.assertIn('Valider la ligne',panel.text)
        self.assertIn('Télécharger le PDF client',panel.text)
        self.assertEqual(self.post(self.path,**dict(self.form,parcours=1,motif='')).status_code,422)
        result = self.post(self.path,parcours=1,**self.form)
        self.assertTrue(result.location.endswith('/documents#verification'))
        screen = self.get('1/documents')
        self.assertIn('0,1234 MWh',screen.text)
        token = re.search('name="version" value="([a-f0-9]{64})"',screen.text)[1]
        pdf = self.post('1/suivi',action='export',format='client',version=token,valider='oui')
        self.assertEqual(pdf.mimetype,'application/pdf')
        self.assertTrue(pdf.data.startswith(b'%PDF'))
        from pypdf import PdfReader
        self.assertIn('0,1234',''.join(p.extract_text() for p in PdfReader(BytesIO(pdf.data)).pages))

    def test_confirm(self):
        self.assertEqual(self.get('1/controle').status_code,200)
        page = self.get(self.path)
        self.assertEqual(page.status_code,200)
        src = re.search(r'src="(/admin/accise/[^"]+original[^"]+)"',page.text)[1].replace('&amp;','&')
        self.assertEqual(self.client.get(src).mimetype,'image/png')
        for change in (dict(confirmation=''),dict(page_reel=42),dict(motif=''),dict(reel='NaN')):
            self.assertEqual(self.post(self.path,**dict(self.form,**change)).status_code,422)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_controles'),0)
        self.assertEqual(self.post(self.path,**self.form).status_code,302)
        self.assertIn('123,4',self.get('1/controle').text)
        self.assertIn('123,4',self.get('1/controle?perimetre=pdl-1').text)
        self.assertEqual(self.get('1/controle?perimetre=pdl-900').status_code,404)
        self.assertEqual(self.get(self.path+'?source=99').status_code,404)
        self.assertEqual(self.get('1/controle/1/2').status_code,200)
        self.assertEqual(self.post(self.path,**self.form).status_code,409)
        self.post(self.path,**dict(self.form,version=2,reel='214',statut='brouillon'))
        self.assertNotIn('123,4',self.get('1/controle').text)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_controles'),2)
        self.assertIn('123.4',self.get(self.path).text)
        self.post(self.path,**dict(self.form,version=3))
        with self.conn.cursor() as cur:
            cur.execute('UPDATE accise_documents SET revision=revision+1')
        self.assertIn('à revoir',self.get('1/controle').text.lower())
        self.assertNotIn('123,4',self.get('1/controle').text)

    def test_withdrawn_document(self):
        self.assertEqual(self.post(self.path,**self.form).status_code,302)
        with self.conn.cursor() as cur:
            cur.execute("UPDATE accise_documents SET etat='retire'")
        self.assertNotIn('123,4',self.get('1/controle').text)
        self.assertEqual(self.get(self.path).status_code,404)
        self.assertEqual(self.scalar('SELECT count(*) FROM accise_controles'),1)

    def test_ledger(self):
        with self.conn.cursor() as cur:
            cur.execute("UPDATE accise_documents SET categorie='liasse'")
        self.assertEqual(self.get(self.path).status_code,200)
        values = dict(self.form,exercice=1,FL='50 000',page_FL=1)
        self.assertEqual(self.post(self.path,**values).status_code,422)
        values['fin']='2025-12-31'
        self.assertEqual(self.post(self.path,**values).status_code,302)
        self.assertIn('50000',self.get('1/controle').text)
