"""Only fill a reviewed, byte-identical original. Never execute embedded PDF actions."""
from datetime import date
from decimal import Decimal
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from zipfile import ZipFile, ZIP_DEFLATED

from pypdf import PdfReader, PdfWriter
from pypdf.generic import DecodedStreamObject, NameObject
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.utils import simpleSplit
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase.pdfmetrics import stringWidth

from . import database as db

MAPPINGS = {m['digest']:m for m in (json.loads(p.read_text(encoding='utf8'))
            for p in (Path(__file__).parent/'cerfa').glob('*.json'))}
TYPES = {m['kind']:m for m in MAPPINGS.values()}
D = Decimal


def digest(b):
    return sha256(b).hexdigest()


def inspect_pdf(data,notice):
    reader = PdfReader(BytesIO(data))
    if reader.is_encrypted or not 1<=notice<=len(reader.pages)<=60:
        raise ValueError('PDF ou page de notice incorrecte.')
    fields = reader.get_fields() or {}
    widgets = {}
    for page in reader.pages:
        for obj in page.annotations or []:
            child = obj.get_object()
            if child.get('/Subtype')!='/Widget':
                continue
            parent = child['/Parent'] if '/Parent' in child else child
            name = parent.get('/T')
            if name:
                widgets.setdefault(name,[]).append(parent.indirect_reference.idnum)
    if any(v.get('/FT')=='/Sig' and v.get('/V') for v in fields.values()):
        raise ValueError('Copie signée interdite.')
    notice_text = '\n'.join(p.extract_text() for p in reader.pages[notice-1:])
    return dict(pages=len(reader.pages),fields={k:str(v.get('/FT')) for k,v in fields.items()},
                widgets=widgets,notice=digest(notice_text.encode()))


def register(cur,meta,data,actor=None):
    if not data.startswith(b'%PDF-') or len(data)>8*1024**2:
        raise ValueError('PDF de 8 Mio maximum attendu.')
    key = digest(data)
    known = MAPPINGS.get(key)
    if known and any(known[k]!=meta[k] for k in ('kind','cerfa','url','year','notice')):
        raise ValueError('Métadonnées incompatibles avec la version officielle.')
    if meta['kind'] not in TYPES or not 2000<=meta['year']<=2100 or not re.fullmatch(
            r'https://www\.impots\.gouv\.fr/sites/default/files/formulaires/[a-z0-9-]+/'
            +str(meta['year'])+r'/[a-zA-Z0-9_-]+\.pdf',meta['url']):
        raise ValueError('Adresse officielle ou millésime incorrect.')
    try:
        info = inspect_pdf(data,meta['notice'])
    except Exception:
        raise ValueError('PDF ou notice illisible. Vérifiez le fichier.') from None
    cur.execute("""INSERT INTO accise_modeles(famille,millesime,reference,cerfa,url,sha256,pdf,
        notice,inventaire,correspondance,auteur) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        ON CONFLICT(sha256) DO NOTHING RETURNING id""",
        (meta['kind'],meta['year'],TYPES[meta['kind']]['reference'],meta['cerfa'],meta['url'],
         key,data,meta['notice'],db.encoded(info),db.encoded(known or {}),actor))
    return cur.fetchone() is not None


def fill(data,mapping,values):
    if MAPPINGS.get(digest(data))!=mapping or not mapping:
        raise ValueError('Modèle différent de la correspondance vérifiée.')
    reader = PdfReader(BytesIO(data))
    fields = reader.get_fields() or {}
    if not fields and mapping.get('zones'):
        return overlay(reader,mapping['zones'],values)
    updates = {k:str(v) for k,v in values.items() if v not in (None,'')}
    # Check that every target in the tree is the very same object as its widget or parent.
    seen = set()
    for page in reader.pages:
        for a in page.annotations or []:
            child = a.get_object()
            if child.get('/Subtype')!='/Widget':
                continue
            parent = child['/Parent'] if '/Parent' in child else child
            key = parent.get('/T')
            if key not in updates:
                continue
            field = fields.get(key)
            if not field or field.indirect_reference!=parent.indirect_reference:
                raise ValueError('Champ PDF ambigu · '+key)
            v = updates[key]
            if field.get('/FT')=='/Ch' and v not in field['/Opt']:
                raise ValueError('Motif absent du millésime · '+v)
            if len(v)>int(parent.get('/MaxLen',400)) or '\n' in v:
                raise ValueError('Valeur trop longue pour la case '+key)
            if field.get('/FT')=='/Tx':
                w = child['/Rect'][2]-child['/Rect'][0]
                match = re.search(r'(\d+) Tf',str(child.get('/DA','')))
                size = int(match[1]) if match else 9
                if stringWidth(v,'Helvetica',size)>float(w)+1:
                    raise ValueError('Texte trop long pour la case '+key+' · abrégez ou contrôlez la source.')
            seen.add(key)
    if seen!=set(updates):
        raise ValueError('Champ non relié au PDF · '+', '.join(sorted(set(updates)-seen)))
    writer = PdfWriter()
    writer.clone_document_from_reader(reader)
    for page in writer.pages:
        if page.annotations:
            writer.update_page_form_field_values(page,updates,auto_regenerate=False)
            # Some viewers have no ZapfDingbats. Give selected buttons a vector check.
            for ref in page.annotations:
                w = ref.get_object()
                if w.get('/Subtype')!='/Widget' or w.get('/AS','/Off')=='/Off':
                    continue
                owner = w['/Parent'] if '/Parent' in w else w
                if owner.get('/T') in updates and owner.get('/FT')=='/Btn':
                    states=w['/AP']['/N']
                    mark=DecodedStreamObject()
                    mark.update(states[w['/AS']])
                    for attr in ('/Filter','/DecodeParms'):
                        mark.pop(attr,None)
                    mark.set_data(b'q 0 G 1.3 w 1.5 5 m 4 2 l 8 8 l S Q')
                    states[NameObject(w['/AS'])]=writer._add_object(mark)
    buf = BytesIO()
    writer.write(buf)
    check = PdfReader(BytesIO(buf.getvalue()))
    result = check.get_fields()
    for k,v in updates.items():
        if str(result[k].get('/V'))!=v:
            raise ValueError('Échec de relecture de la case '+k)
    return buf.getvalue()


def overlay(reader,zones,values):
    writer = PdfWriter()
    writer.clone_document_from_reader(reader)
    for n,page in enumerate(writer.pages,1):
        buf = BytesIO()
        painter = Canvas(buf,pagesize=(float(page.mediabox.width),float(page.mediabox.height)))
        for k,v in values.items():
            index,x,y,width,size = zones[k]
            if index!=n:
                continue
            if stringWidth(str(v),'Helvetica',size)>width:
                raise ValueError('Dépassement de la zone '+k)
            painter.setFont('Helvetica',size)
            painter.drawString(x,y,str(v))
        painter.showPage()
        painter.save()
        page.merge_page(PdfReader(BytesIO(buf.getvalue())).pages[0])
    output = BytesIO()
    writer.write(output)
    return output.getvalue()


def package(files):
    out = BytesIO()
    with ZipFile(out,'w',ZIP_DEFLATED) as z:
        for name,data in files.items():
            z.writestr(name,data)
    return out.getvalue()


def sheet(info):
    buf = BytesIO()
    c = Canvas(buf,pagesize=A4)
    c.setTitle('Fiche de saisie 3310-TIC · préparation')
    def start():
        c.setFillColorRGB(.08,.2,.34)
        c.rect(0,746,596,96,fill=1,stroke=0)
        c.setFillColorRGB(1,1,1)
        c.setFont('Helvetica-Bold',18)
        c.drawString(38,798,'3310-TIC   /   Fiche de télédéclaration')
        c.setFont('Helvetica',10)
        c.drawString(38,770,'Préparation uniquement   •   Aucun dépôt effectué   •   Montants en euros')
        c.setFillColorRGB(.2,.34,.45)
        c.drawString(38,25,'Synergy Accise   /   Étude '+str(info['etude'])+'   /   Page '+str(c.getPageNumber()))
        return 715
    y = start()
    def line(value,title=False):
        nonlocal y
        font,size = ('Helvetica-Bold',12) if title else ('Helvetica',10)
        for part in simpleSplit(value,font,size,514):
            if y<(110 if title else 58):
                c.showPage()
                y = start()
            c.setFillColorRGB(*((.02,.4,.4) if title else (.1,.2,.32)))
            c.setFont(font,size)
            c.drawString(38,y,part)
            y-=17
        y-=4
    line(info['nom']+'   /   SIREN '+info['siren'],True)
    line(info['periode']+'   •   Cadre I et cadre II, électricité   •   '+info['reference'])
    for row in info['groupes']:
        line('PDL '+row['pdl']+'   /   '+row['site'],True)
        line('SIRET '+row['siret']+'   •   APE '+row['naf']+'   •   Motif '+row['code']+'   •   '+row['regle'])
        line('G   '+row['volume']+' MWh sur le site    H   '+row['part']+' %    Éligibles   '+row['eligible']+' MWh')
        line('I   Due '+row['due']+'    J   Payée '+row['payee']+'    K   Régularisation '+row['solde'])
        line('Majoration ZNI    L   Due '+row['zd']+'    M   Payée '+row['zp']+'    N   Écart '+row['zs'])
        if row.get('va'):
            line('O   Entreprise    P   VA '+row['va']+'    Q   '+info['mwh']+' MWh    R   '+row['ratio']+' %')
        for x in row['lignes']:
            line(x['debut']+' au '+x['fin']+'   /   '+x['ref']+'   /   '+x['eligible']+' MWh à '+x['tarif']+' €/MWh')
    line('Reports sur la déclaration principale de TVA',True)
    for k,label in [('solde','S   Accise'),('solde_zni','T   Majoration ZNI')]:
        v=D(info[k])
        line(label+'   '+str(v)+' €   /   '+('Crédit en colonne (a)' if v<0 else 'Ligne Z1' if v>0 else 'Solde nul'))
    line('Contrôles avant saisie',True)
    line('Vérifier le millésime, la période et le sens des montants avec la notice du 3310-TIC. Joindre l’annexe dans la téléprocédure TVA applicable. Ne pas additionner plusieurs versions.')
    line('Conserver les factures, avoirs, preuves de paiement, états ERA et justificatifs comptables et techniques des usages et des tarifs.')
    line('Source DGFiP   /   '+info['url'])
    c.save()
    return buf.getvalue()
