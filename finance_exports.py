"""Server-side PDF and Excel exports, with escaped text and numeric cells."""
from io import BytesIO
from decimal import Decimal
from xml.sax.saxutils import escape
from zipfile import ZipFile, ZIP_DEFLATED
from pathlib import Path

from finance_core import finance_date, summarize


ALEO_LOGO = str(Path(__file__).parent / 'static' / 'branding' / 'aleo-conseils-logo.png')


def pdf_document(title, subtitle, headers, rows, notes=(), landscape=False, logo=ALEO_LOGO, brand='Aléo Conseils'):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape as rotate
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle, Spacer, Image
    stream = BytesIO()
    doc = SimpleDocTemplate(stream,pagesize=rotate(A4) if landscape else A4,
        leftMargin=30,rightMargin=30,topMargin=30,bottomMargin=36,title=title,author=brand)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='Cell',fontSize=8,leading=11,wordWrap='CJK'))
    def p(value,style='Cell'):
        return Paragraph(escape(str(value if value is not None else '—')).replace('\n','<br/>'),styles[style])
    story = []
    if logo:
        mark=Image(logo)
        scale=min(120/mark.imageWidth,48/mark.imageHeight)
        mark.drawWidth=mark.imageWidth*scale
        mark.drawHeight=mark.imageHeight*scale
        mark.hAlign='LEFT'
        story += [mark,Spacer(1,10)]
    story += [p(title,'Title'),p(subtitle),Spacer(1,14)]
    data = [[p(h) for h in headers]] + [[p(v) for v in row] for row in rows]
    if len(headers)==4:
        widths=[doc.width*.49,doc.width*.17,doc.width*.17,doc.width*.17]
    else:
        widths=[doc.width/len(headers)]*len(headers)
    table = Table(data,colWidths=widths,repeatRows=1,hAlign='LEFT')
    table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#dcebef')),
        ('VALIGN',(0,0),(-1,-1),'TOP'),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#f4f7fa')]),
        ('TOPPADDING',(0,0),(-1,-1),7),('BOTTOMPADDING',(0,0),(-1,-1),7)]))
    story += [table,Spacer(1,14)] + [p(note) for note in notes]
    def footer(canvas,document):
        canvas.setFont('Helvetica',8)
        canvas.drawString(30,18,brand)
        canvas.drawRightString(doc.pagesize[0]-30,18,f'Page {document.page}')
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    stream.seek(0)
    return stream


def invoice_pdf(invoice,lines,logo=ALEO_LOGO):
    issuer,recipient=invoice['issuer'],invoice['recipient']
    title=('AVOIR' if invoice['kind']=='credit' else 'FACTURE')+' '+(invoice['number'] or 'BROUILLON — NON ÉMISE')
    def address(party):
        return '\n'.join(str(party.get(f) or '') for f in ('company','name','legal_form','address','postal_code','city','siren','siret','vat_number','email','phone'))
    subtitle=f'Émetteur :\n{address(issuer)}\n\nDestinataire :\n{address(recipient)}\n\nÉmission : {finance_date(invoice["issued_on"])} · Échéance : {finance_date(invoice["due_on"])} · Période : {invoice["period"]}'
    rows=[(l['label'],finance_date(l['snapshot'].get('signed_on','')),l['snapshot'].get('ca',''),f'{l["amount"]:.2f} €') for l in lines]
    notes=[f'Total HT : {invoice["net"]:.2f} €',f'TVA {invoice["vat_rate"]} % : {invoice["tax"]:.2f} €',
           f'Total TTC : {invoice["total"]:.2f} €',f'IBAN : {issuer.get("iban","")} · BIC : {issuer.get("bic","")}',
           issuer.get('vat_regime',''),issuer.get('legal_notes','')]
    if issuer.get('accise_private'):
        return pdf_document(title,subtitle,['Prestation','Montant HT'],[(r[0],r[-1]) for r in rows],notes,logo=None,brand='Synergy Group')
    return pdf_document(title,subtitle,['Prestation / client','Signature','CA ALEO HT','Commission HT'],rows,notes,logo=logo)


def spreadsheet(headers,rows):
    ns='http://schemas.openxmlformats.org/spreadsheetml/2006/main'
    data=[]
    for i,values in enumerate([headers,*rows],1):
        cells=[]
        for j,value in enumerate(values):
            ref=f'{chr(65+j)}{i}'
            if isinstance(value,(Decimal,int)):
                cells.append(f'<c r="{ref}"><v>{value}</v></c>')
            else:
                text=''.join(c for c in str(value or '') if ord(c)>=32 or c in '\n\t')
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{escape(text)}</t></is></c>')
        data.append(f'<row r="{i}">'+''.join(cells)+'</row>')
    stream=BytesIO()
    with ZipFile(stream,'w',ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml','<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
        z.writestr('_rels/.rels','<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr('xl/workbook.xml',f'<workbook xmlns="{ns}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Finances" sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr('xl/_rels/workbook.xml.rels','<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr('xl/worksheets/sheet1.xml',f'<worksheet xmlns="{ns}"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols><col min="1" max="{len(headers)}" width="24" customWidth="1"/></cols><sheetData>'+''.join(data)+f'</sheetData><autoFilter ref="A1:{chr(64+len(headers))}{len(rows)+1}"/></worksheet>')
    stream.seek(0)
    return stream


def team_notes(rows):
    from finance_billing import team_recap
    recap = team_recap(rows)
    return ['Commissions par commercial'] + [
        line[0] + ' · ' + ' · '.join(f'{label} {amount}' for label, amount in zip(recap['headers'][1:], line[1:]))
        for line in recap['lines']
    ] + ['   /   '.join(f'{key} {value}' for key, value in recap['labels'])]


def report(rows,fmt,filters,*,global_team=False):
    headers=['Client','Commercial','Bénéficiaire','Rémunération','Signature','Fournisseur','Partenaire','Énergie',
             'CA ALEO','Commission HT','Décommission','Contestée','Régularisation','Encaissé HT','Solde HT','À facturer HT','Facturation prévue','Paiement prévu']
    fields=['client_name','commercial','beneficiary','category_label','signed_on','supplier_name','partner','energy_type',
            'ca','amount','clawback','disputed','regularization','received','remaining','to_invoice','billing_on','payable_on']
    if fmt=='xlsx':
        return spreadsheet(headers,[[finance_date(r.get(f)) if f.endswith('_on') else r.get(f) for f in fields] for r in rows])
    totals=summarize(rows)
    values=[(r.get('commercial') or '—',r['client_name'],r['category_label'],r['amount'],r['clawback'],r['received'],r['remaining'],finance_date(r['payable_on'])) for r in rows]
    return pdf_document('Aléo Conseils — Synthèse financière',
        'Filtres : '+', '.join(f'{k}={finance_date(v) if k in ("start", "end") else v}' for k,v in filters.items())+'\nCA ALEO dédupliqué : '+str(totals['ca'])+' €',
        ['Commercial','Client','Rémunération','Brut HT','Décommission','Encaissé HT','Solde HT','Paiement prévu'],values,
        [f'Commissions nettes : {totals["net"]} € · reste à facturer : {totals["to_invoice"]} €',
         'Le CA Aléo est compté une seule fois par revenu.'] + (team_notes(rows) if global_team else []),landscape=True)


def billing_report(rows,fmt,filters,*,global_team=False):
    """Use exactly the dashboard model; never issue or mark commissions as invoiced."""
    selected=[r for r in rows if r['to_invoice']>0]
    selected.sort(key=lambda r:(r['beneficiary'],r['category'],r['revenue_id']))
    headers=['Émetteur','Rémunération','Client','Signature','Fournisseur','Partenaire','CA ALEO HT','Commission HT',
             'Décommission HT','Régularisation HT','Encaissé HT','Reste à facturer HT','Facturation prévue','Paiement prévu']
    fields=['beneficiary','category_label','client_name','signed_on','supplier_name','partner','ca','amount',
            'clawback','regularization','received','to_invoice','billing_on','payable_on']
    if fmt=='xlsx':
        return spreadsheet(headers,[[finance_date(r.get(f)) if f.endswith('_on') else r.get(f) for f in fields] for r in selected])
    values=[(r['beneficiary']+' — '+r['category_label'],r.get('commercial') or '—',
             r['client_name']+'\n'+str(r.get('supplier_name') or '')+' / '+str(r.get('partner') or ''),
             finance_date(r['signed_on']),f"{r['ca']:.2f} €",f"{r['clawback']:.2f} €",f"{r['to_invoice']:.2f} €") for r in selected]
    total=sum((r['to_invoice'] for r in selected),Decimal(0))
    return pdf_document('Appel à facturation — ALEO',
        'Période : '+str(finance_date(filters.get('start')) or filters.get('year') or '')+
        (' à '+str(finance_date(filters['end'])) if filters.get('end') else '')+
        (' · mois '+str(filters['month']) if filters.get('month') else '')+
        '\nÉmetteur(s) : '+(', '.join(sorted({r['beneficiary'] for r in selected})) or 'Aucune ligne à facturer')+
        '\nDate de référence : '+{'accounting':'date du CA','signature':'signature du contrat','billing':'facturation prévue','payment':'paiement prévu'}.get(filters.get('basis','accounting'),'date du CA'),
        ['Émetteur / rémunération','Commercial','Client','Signature','CA ALEO HT','Décommission HT','À facturer HT'],values,
        [f'Total restant à facturer : {total:.2f} € HT.',
         'Le reste à facturer déduit les montants déjà réservés ou facturés, dont les acomptes. Les décommissions confirmées et régularisations sont prises en compte.',
         'Le CA ALEO peut apparaître pour plusieurs bénéficiaires : ne pas additionner ces doublons.',
         'Document préparatoire. Ne vaut ni facture, ni preuve de paiement.'] + (team_notes(selected) if global_team else []),landscape=True)
