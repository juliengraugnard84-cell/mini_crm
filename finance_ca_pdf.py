"""CA dashboard export. The server supplies the scope and the stored shares."""
from collections import defaultdict
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

from commissions import personal_sale
from finance_core import money, period

LOGO = Path(__file__).parent / 'static' / 'branding' / 'aleo-conseils-logo.png'


def amounts(rows, admin):
    dossiers = {}
    for row in rows:
        rec = dossiers.setdefault(row['revenue_id'], dict(
            name=row['commercial'] or 'Non attribué', client=row['client_name'] or '—',
            ca=money(row['ca']), signed=row['signed_on'], due=row['payable_on'], clients=None, team=None))
        rec[row['category']] = money(row['amount'])
    for rec in dossiers.values():
        if admin and personal_sale(rec['name']) and rec['team'] is None:
            rec['team'] = Decimal('0.00')
        if admin and rec['team'] is not None and rec['clients'] is not None:
            rec['aleo'] = rec['ca'] - rec['clients'] - rec['team']
    return sorted(dossiers.values(), key=lambda r: (r['name'].casefold(), r['client'].casefold()))


def ca_pdf(rows, filters, admin=False):
    from reportlab.lib.colors import HexColor
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle, Spacer, KeepTogether

    first, last = period(filters)
    basis = filters.get('basis') or ('payment' if filters.get('view') == 'forecast' else 'accounting')
    scope = {'accounting':'Date du CA', 'signature':'Signature', 'payment':'Paiement prévu',
             'billing':'Facturation prévue'}[basis]
    records = amounts(rows, admin)
    fields = [('ca', 'CA généré'), ('clients', 'Part commercial')]
    if admin:
        fields.extend([('aleo', 'Commission Aléo'), ('team', 'Part admin')])
    navy, blue, pale = '#18324A', '#006894', '#EAF5FA'
    stream = BytesIO()
    doc = SimpleDocTemplate(stream, pagesize=landscape(A4), leftMargin=28, rightMargin=28,
                            topMargin=82, bottomMargin=38, title='Répartition du chiffre d’affaires',
                            author='Aléo Conseils')

    def page(canvas, doc):
        canvas.drawImage(str(LOGO), 28, 521, width=153, height=60, preserveAspectRatio=True, mask='auto')
        canvas.setFillColor(HexColor(navy))
        canvas.setFont('Helvetica-Bold', 17)
        canvas.drawRightString(807, 553, 'Répartition du chiffre d’affaires')
        canvas.setFont('Helvetica', 10)
        canvas.drawRightString(807, 533, f'{scope}  ·  du {first:%d/%m/%y} au {last:%d/%m/%y}')
        canvas.setStrokeColor(HexColor(blue))
        canvas.line(34, 518, 807, 518)
        canvas.setFont('Helvetica', 8)
        canvas.drawString(34, 22, 'Aléo Conseils   /   Montants HT avant ajustements')
        canvas.drawRightString(807, 22, f'Page {doc.page}')

    def cell(text, bold=False, right=False, color=navy, size=9):
        return Paragraph(escape(str(text)), ParagraphStyle('ca', fontSize=size, leading=size+3,
            fontName='Helvetica-Bold' if bold else 'Helvetica', alignment=2 if right else 0,
            textColor=HexColor(color)))

    def euro(value):
        if value is None:
            return 'À vérifier'
        return f'{value:,.2f}'.replace(',', ' ').replace('.', ',') + ' €'

    def totals(items):
        return [sum((r[key] for r in items), Decimal(0)) if all(r.get(key) is not None for r in items)
                else None for key, _ in fields]

    def table(headers, data, widths, text_columns, footer=False):
        head = [cell(label, True, i >= text_columns, '#FFFFFF') for i, label in enumerate(headers)]
        styles = [('BACKGROUND', (0,0), (-1,0), HexColor(navy)),
                  ('ROWBACKGROUNDS', (0,1), (-1,-1), [HexColor('#FFFFFF'), HexColor('#F4F8FA')]),
                  ('TOPPADDING', (0,0), (-1,-1), 6), ('BOTTOMPADDING', (0,0), (-1,-1), 6),
                  ('VALIGN', (0,0), (-1,-1), 'MIDDLE')]
        if footer:
            styles.extend([('BACKGROUND', (0,-1), (-1,-1), HexColor(pale)),
                           ('NOSPLIT', (0,-2), (-1,-1))])
        return Table([head, *data], colWidths=widths, repeatRows=1, style=TableStyle(styles))

    labels = [label for _,label in fields]
    overall = totals(records)
    cards = Table([[cell(label, True, color=blue) for label in labels],
                   [cell(euro(value), True, size=14) for value in overall]],
                  colWidths=[773/len(fields)]*len(fields),
                  style=TableStyle([('BACKGROUND',(0,0),(-1,-1),HexColor(pale))]))
    story = [cards, Spacer(1,14)]
    groups = defaultdict(list)
    details = []
    for r in records:
        groups[r['name']].append(r)
        signed = r['signed'].strftime('%d/%m/%y') if r['signed'] else '—'
        due = r['due'].replace(day=1).strftime('%d/%m/%y') if r['due'] else '—'
        details.append([cell(r['name'],True),cell(r['client']),cell(signed),cell(due)] +
                       [cell(euro(r.get(k)),right=True) for k,_ in fields])
    if details:
        widths = [96,166,66,85] if admin else [130,220,85,100]
        story.extend([cell(f'Détail des dossiers ({len(records)})',True,size=12), Spacer(1,6),
                      table(['Commercial','Client','Signature','Paiement prévu',*labels],details,
                            widths+[(773-sum(widths))/len(fields)]*len(fields),4)])
        recap = [[cell(name)] + [cell(euro(v),right=True) for v in totals(items)]
                 for name, items in groups.items()]
        recap.append([cell('Total général',True)]+[cell(euro(v),True,True,blue) for v in overall])
        story.append(KeepTogether([Spacer(1,16),cell('Répartition par commercial',True,size=12),Spacer(1,6),
            table(['Commercial',*labels],recap,[201]+[572/len(fields)]*len(fields),1,True)]))
        if admin:
            story.extend([Spacer(1,8),cell('Commission Aléo = CA généré - part du commercial - part admin.',size=8)])
        if None in overall:
            story.append(cell('À vérifier · Une part manque dans la sélection. Aucun montant manquant n’est estimé.',color='#944512'))
    else:
        story.append(cell('Aucun dossier sur cette période.'))
    doc.build(story,onFirstPage=page,onLaterPages=page)
    stream.seek(0)
    return stream
