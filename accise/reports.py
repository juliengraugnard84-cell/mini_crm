"""Case-scoped deliverables. Internal material is kept outside the client report."""
from datetime import date
from decimal import Decimal
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape
from zipfile import ZipFile, ZIP_DEFLATED

from flask import abort
from . import database as db, forms, intake, french, fiscal
from .domain import number

LETTERS = {
    'Mandat de représentation': 'Je soussigné(e), {representant}, représentant {entreprise}, confie à [mandataire] la mission suivante [périmètre, durée et limites].',
    'Demande de remboursement': 'Nous sollicitons l’examen de la demande de {entreprise} pour [périodes, fondement et montant vérifiés].',
    'Attestation d’activité': 'Je soussigné(e), {representant}, atteste que {entreprise} exerce [activité réelle, sites et usages concernés].',
    'Transmission': 'Veuillez trouver ci-joint les pièces concernant {entreprise} [référence et liste des pièces].',
    'Relance': 'Nous souhaitons connaître l’avancement du dossier de {entreprise} [référence et date du dépôt].',
    'Pièces complémentaires': 'Pour compléter l’étude de {entreprise}, merci de nous transmettre [liste des pièces].',
    'Accompagnement fournisseur': 'Merci de vérifier la prise en compte de l’attestation de {entreprise} [points de livraison et périodes].'
}
FOLDERS = ('Synthese_etude','Mandat','Formulaires_CERFA','Calcul_valeur_ajoutee',
           'Etats_recapitulatifs','Factures_electricite','Liasses_fiscales','Justificatifs_activite',
           'References_reglementaires','Instructions_teledeclaration','Attestation_fournisseur',
           'Courriers_accompagnement')
DEST = {2:['mandat'],6:['facture','regularisation','avoir','releve'],
        7:['liasse','bilan','resultat','annexe'],8:['activite','contrat'],11:['attestation'],
        12:['courrier','decision']}


def describe(values):
    return ' · '.join(f'{k} = {french(v)}' for k,v in values.items() if v is not None)


def valid(data):
    return [s for s in data['studies'] if s['usable']]


def report(data, mode, letter=None):
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.colors import HexColor
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.pagesizes import A4
    case, state = data['case'], data['state']
    stream = BytesIO()
    doc = SimpleDocTemplate(stream,pagesize=A4,leftMargin=40,rightMargin=40,topMargin=86,bottomMargin=54,
                            author='Synergy Group Consulting',title=mode)
    logo = Path(__file__).resolve().parents[1]/'static/branding/synergygroup-logo.png'
    navy, teal = HexColor('#183356'), HexColor('#007875')
    def frame(c, d):
        c.drawImage(str(logo),40,773,130,50,preserveAspectRatio=True,anchor='w',mask='auto')
        c.setFillColor(navy)
        c.setFont('Helvetica-Bold',9)
        c.drawRightString(555,796,'SYNERGY GROUP CONSULTING     /     ACCISE')
        c.setStrokeColor(teal)
        c.line(40,765,555,765)
        c.setFont('Helvetica',8)
        c.drawString(40,30,mode+'   /   '+french(date.today())+'   /   Confidentiel')
        c.drawRightString(555,30,'Page '+str(d.page))
    story = []
    def paragraph(value,size=10,bold=False,color=navy):
        return Paragraph(escape(french(value)).replace('\n','<br/>'),
            ParagraphStyle('p',fontName='Helvetica-Bold' if bold else 'Helvetica',fontSize=size,
                           leading=size*1.38,textColor=color,spaceAfter=5))
    def title(label):
        story.extend([Spacer(1,9),paragraph(label,13,True,teal)])
        story[-1].keepWithNext = True
    def line(value):
        story.append(paragraph(value))
    def table(headers, rows):
        cells = [[paragraph(v,9,True,HexColor('#ffffff')) for v in headers]]
        cells.extend([paragraph(v,9) for v in row] for row in rows)
        if len(cells)>1:
            story.append(Table(cells,colWidths=[502/len(headers)]*len(headers),repeatRows=1,
                style=TableStyle([('BACKGROUND',(0,0),(-1,0),navy),('VALIGN',(0,0),(-1,-1),'TOP'),
                        ('ROWBACKGROUNDS',(0,1),(-1,-1),[HexColor('#eef5f7'),HexColor('#fafbfc')])])))
    story.append(paragraph(mode,21,True))
    line(case['entreprise']+'   /   SIREN '+(case['siren'] or 'à compléter'))
    line(' · '.join(filter(None,[case['profil'].get('siege'),case['secteur'],case['profil'].get('naf')])))
    if letter:
        title('Objet de la correspondance')
        line(letter)
        title('Date et signature')
    else:
        internal = mode=='Rapport technique interne'
        if mode!='Justificatif de valeur ajoutée':
            title('Périmètre de l’étude')
            line('Évaluer l’accise sur l’électricité et les possibilités de remboursement sur les périodes contrôlées.')
            for site in data['sites']:
                line(f"{site['nom']} · {site['siret']} · {site['adresse']}")
            table(['Site','Point de livraison','Référence annuelle (MWh)'],
                  [(m['site'],m['reference'],m['mwh']) for m in data['meters']])
            measured = [(name,real/1000,estimated/1000,(real+estimated)/1000)
                        for (group,name),(real,estimated) in data.get('volumes',[]) if group=='Compteur']
            if measured:
                title('Consommation des pièces contrôlées')
                line('Volumes cumulés sur les périodes disponibles, indépendamment du périmètre fiscal retenu.')
                table(['Point','Réel (MWh)','Estimé (MWh)','Total (MWh)'],measured)
        for s in data['studies']:
            r = s['resultat']
            title(f"{french(s['debut'])} au {french(s['fin'])} · étude {s['id']}")
            negative = s['empreinte']==data['stamp'] and r['statut']==fiscal.NO
            if not s['usable'] and not negative:
                line('Conclusion suspendue. Vérifier les justificatifs, la version de l’étude et les échéances.')
            if s['usable'] or negative or internal:
                line(('Résultat enregistré · ' if internal else '') + r['statut'])
                line('Consommation sélectionnée · '+french(sum(Decimal(x['mwh']) for x in r['lignes']))+
                     ' MWh     /     Accise facturée · '+french(sum(Decimal(x['facturee']) for x in r['lignes']))+' €')
                table(['Point','Début','Fin','MWh','Accise (€)','Solde (€)'],
                      [(x.get('pdl'),x.get('debut'),x.get('fin'),x['mwh'],x['facturee'],
                        x['solde'] if s['usable'] else None) for x in r['lignes']])
            if s['usable']:
                line('Remboursement potentiel sur cette sélection · '+french(Decimal(r['potentiel']))+' €')
            if internal or (mode=='Justificatif de valeur ajoutée' and s['usable']):
                line('Comptabilité · '+describe(s['parametres'].get('compta',{})))
                for code,reg in s['sources']['regles'].items():
                    d = reg['definition']
                    line(f"{code} v{reg.get('version','?')} · {d.get('titre','')} · {d.get('article','')}")
                    line(d.get('conditions'))
                    line(d.get('formule'))
                    line(describe(r['ratios'].get(code,{})))
                    line(d.get('url'))
            if internal:
                line('Hypothèses · '+describe(s['parametres']))
                for x in r['lignes']:
                    line(describe(x))
                for warning in r.get('alertes', []):
                    line(warning)
        if mode!='Justificatif de valeur ajoutée':
            title('Économies futures indicatives')
            if not state['plans']:
                line('Aucune hypothèse de tarif renseignée.')
            else:
                line('Volume annuel en MWh × écart des tarifs en €/MWh. Application à confirmer avec le fournisseur.')
                table(['Année','Point','MWh','Actuel','Réduit','Gain (€)'],
                      [(p[k] for k in ('annee','reference','mwh','actuel','reduit','gain')) for p in state['plans'].values()])
                for (y,site),gain in sorted(state['savings'].items()):
                    line(f'{y} · {site} · {french(gain)} €')
            title('Pièces à vérifier et prochaines étapes')
            for gap in data['missing']:
                line(gap)
            if not data['docs']:
                line('Factures et justificatifs comptables à fournir.')
            if data['alerts']:
                line('Des contrôles restent ouverts. Faire confirmer la liste des pièces avant dépôt.')
            line('Vérifier le périmètre et les justificatifs, puis faire valider les montants et les signatures.')
            title('Conclusion')
            if valid(data):
                line('Total potentiel sur les études exploitables · '+french(state['potential'])+' €')
            else:
                line('Aucun remboursement chiffrable sur une étude exploitable à ce jour.')
            line('Les estimations sont conditionnelles et limitées aux éléments examinés. Elles ne garantissent ni remboursement ni tarif réduit.')
        if internal:
            title('Inventaire des pièces et contrôles')
            for row in data['inventory']+data['rows']:
                line(describe({k:v for k,v in row.items() if k not in ('pages','contenu','texte')}))
            for alert in data['alerts']:
                line(alert)
            title('Historique des validations et suivi interne')
            for row in data['audit']+data['events']:
                line(describe(row))
    doc.build(story,onFirstPage=frame,onLaterPages=frame)
    return stream.getvalue()


def workbook(data, internal):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
    book = Workbook()
    def sheet(title, headers, rows):
        ws = book.create_sheet(title) if book.active['A1'].value else book.active
        ws.title = title
        ws.freeze_panes = 'B2'
        for i,row in enumerate([headers,*rows],1):
            for j,value in enumerate(row,1):
                cell = ws.cell(i,j,value)
                if isinstance(value,str):
                    cell.data_type = 's'
                if isinstance(value,Decimal):
                    cell.number_format = '#,##0.00####'
                cell.alignment = Alignment(vertical='top',wrap_text=True)
                if i==1:
                    ws.column_dimensions[get_column_letter(j)].width = max(20,len(value)+4)
                    cell.font = Font(color='FFFFFF',bold=True)
                if i==1 or i%2==0:
                    cell.fill = PatternFill('solid',fgColor='183356' if i==1 else 'EAF4F4')
        ws.auto_filter.ref = ws.dimensions
    sheet('Étude',['Entreprise','SIREN','Date','Portée'],
          [(data['case']['entreprise'],data['case']['siren'],date.today(),'Estimations conditionnelles sur études exploitables uniquement')])
    fields = ['mwh','eligible','facturee','supportee','tarif','du','avoir','deja','ajustement','solde']
    sheet('Consommations et accise',['Étude','Site','SIRET','Point','Facture','Du','Au','MWh','Éligible MWh',
        'Facturée €','Supportée €','Tarif €/MWh','Due €','Avoir €','Déjà obtenu €','Ajustement €','Solde €'],
        [(s['id'],x.get('site'),x.get('siret'),x.get('pdl'),x.get('numero'),date.fromisoformat(x['debut']),
          date.fromisoformat(x['fin']),*[Decimal(x[k]) for k in fields]) for s in valid(data) for x in s['resultat']['lignes']])
    sheet('Optimisation',['Année','Site','Point','MWh','Actuel €/MWh','Réduit €/MWh','Estimation €'],
        [(p['annee'],p['site'],p['reference'],*[Decimal(p[k]) for k in ('mwh','actuel','reduit','gain')])
         for p in data['state']['plans'].values()])
    if internal:
        sheet('Justificatifs',['Pièce','Type','Version','État'],[(d['nom'],d['categorie'],d['revision'],d['etat']) for d in data['inventory']])
        sheet('Remboursements',['Référence','Montant €'],[(k,Decimal(v['montant'])) for k,v in data['state']['refunds'].items()])
        from .operations import METRICS
        sheet('Finances',list(METRICS.values()),[[data['state'].get(k) for k in METRICS]])
    stream = BytesIO()
    book.save(stream)
    return stream.getvalue()


def export(cur, crm, data, form):
    case_id = data['case']['id']
    data['missing'] = data['gaps'] + [a for a in data['alerts'] if
        'liasse ou résultat à valider' in a or 'sans facture validée' in a]
    cur.execute('SELECT nom,siret,adresse FROM accise_etablissements WHERE dossier_id=%s ORDER BY id',(case_id,))
    data['sites'] = [dict(r) for r in cur.fetchall()]
    cur.execute('SELECT id,nom,categorie,revision,etat FROM accise_documents WHERE dossier_id=%s ORDER BY id',(case_id,))
    data['inventory'] = [dict(r) for r in cur.fetchall()]
    cur.execute('SELECT instant,auteur,operation,motif FROM accise_historique WHERE dossier_id=%s ORDER BY id',(case_id,))
    data['audit'] = [dict(r) for r in cur.fetchall()]
    fmt = form.get('format')
    if fmt in ('client','interne'):
        return fmt+'.pdf', report(data,'Rapport technique interne' if fmt=='interne' else 'Étude de l’accise'), []
    if fmt=='excel':
        return 'Suivi-interne.xlsx', workbook(data,True), []
    def letter(key):
        body = data['state']['letters'].get(key)
        if not body or key not in LETTERS or '[' in body or '{' in body:
            raise ValueError('Complétez et enregistrez le courrier avant validation.')
        if key in ('Demande de remboursement','Accompagnement fournisseur') and not valid(data):
            raise ValueError('Une étude exploitable est nécessaire.')
        return report(data,key,body)
    if fmt=='courrier':
        return 'Courrier.pdf', letter(form.get('type')), [form.get('type')]
    if fmt!='zip':
        abort(400)
    out = BytesIO()
    index = ['Dossier de travail confidentiel. Ne pas transmettre en bloc.']
    root = 'Dossier_CSPE_Client/'
    with ZipFile(out,'w',ZIP_DEFLATED) as z:
        folders = {i:root+f'{i:02}_{name}/' for i,name in enumerate(FOLDERS,1)}
        for path in folders.values():
            z.writestr(path,b'')
        size = 0
        def add(i,name,body,status):
            nonlocal size
            size += len(body)
            if size > 64*1024**2:
                raise ValueError('Sélection supérieure à 64 Mo. Réduisez le nombre de pièces.')
            path = folders[i]+name
            z.writestr(path,body)
            index.append(status+' · '+path[len(root):])
        add(1,'Etude.pdf',report(data,'Étude de l’accise'),'À conserver')
        if form.get('interne'):
            add(1,'INTERNE.pdf',report(data,'Rapport technique interne'),'Interne')
        add(5,'Etats.xlsx',workbook(data,False),'À conserver')
        if valid(data):
            add(4,'Justificatif.pdf',report(data,'Justificatif de valeur ajoutée'),'À conserver')
            refs = [describe(reg['definition']) for s in valid(data) for reg in s['sources']['regles'].values()]
            add(9,'Sources.txt','\n'.join(refs),'À conserver')
        for key in set(form.getlist('lettre')):
            body = letter(key)
            i = list(LETTERS).index(key)
            add({0:2,2:8,6:11}.get(i,12),f'Courrier-{i+1}.pdf',body,'À signer')
        for key in set(map(number,form.getlist('piece'))):
            doc = db.one(cur,"""SELECT * FROM accise_documents WHERE id=%s AND dossier_id=%s
                         AND etat='actif' AND extension<>'zip'""",(key,case_id))
            dest = next((i for i,kinds in DEST.items() if doc['categorie'] in kinds),None)
            if not dest or not doc['extension'].isalnum():
                raise ValueError('Vérifiez le classement de la pièce.')
            try:
                raw = intake.read(crm,doc)
            except Exception:
                raise ValueError('Original inaccessible ou intégrité non vérifiée.') from None
            add(dest,f"Piece-{key}.{doc['extension']}",raw,'À transmettre après contrôle')
        if form.get('cerfa'):
            models = forms.catalogue(cur)
            count = 0
            for study in valid(data):
                cur.execute("""SELECT * FROM accise_declarations WHERE dossier_id=%s AND etude_id=%s
                               ORDER BY id DESC LIMIT 1""",(case_id,study['id']))
                item = cur.fetchone()
                if not item:
                    continue
                if not item['valide'] or not forms.check_version(item,study,forms.suitable(models,study),item['id']):
                    raise ValueError('CERFA à revalider.')
                raw = bytes(item['fichiers'])
                if sha256(raw).hexdigest()!=item['sha256']:
                    abort(409)
                with ZipFile(BytesIO(raw)) as archive:
                    for j,name in enumerate(item['donnees']['noms']):
                        if not name.lower().endswith('.pdf'):
                            continue
                        dest = {'ATT':11,'Fiche':10,'VA':4}.get(name.split('-')[0],3)
                        add(dest,f"Formulaire-{item['id']}-{j+1}.pdf",archive.read(name),
                            'À conserver' if dest==10 else 'À signer')
                        count += 1
            if not count:
                raise ValueError('Aucun formulaire validé et à jour.')
        index.extend('Manquant ou à vérifier · '+a for a in data['missing'])
        if not valid(data):
            index.append('Manquant · étude exploitable')
        if not data['docs']:
            index.append('Manquant · pièces justificatives')
        index.append('À vérifier · modalités de télédéclaration auprès des services compétents.')
        z.writestr(root+'Index.txt','\n'.join(index))
    return 'Dossier_CSPE_Client.zip',out.getvalue(),index
