"""Compact monthly and calendar-year accounting exports."""
from datetime import date
from io import BytesIO
from xml.sax.saxutils import escape

from commissions import commission_summary
from finance_exports import ALEO_LOGO

MONTHS = ('Janvier', 'Février', 'Mars', 'Avril', 'Mai', 'Juin', 'Juillet',
          'Août', 'Septembre', 'Octobre', 'Novembre', 'Décembre')


def accounting_pdf(rows, year, month=None, admin=False, scope='Tous les commerciaux'):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

    summary = commission_summary([dict(row) for row in rows])
    period = f'{MONTHS[month - 1]} {year}' if month else f'Exercice {year} - janvier à décembre'
    stream = BytesIO()
    doc = SimpleDocTemplate(stream, pagesize=A4, leftMargin=30, rightMargin=30,
                            topMargin=62, bottomMargin=38, title=f'Commissions - {period}', author='Aléo Conseils')
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='AccountingCell', fontSize=8, leading=11))
    styles.add(ParagraphStyle(name='AccountingMoney', parent=styles['AccountingCell'], alignment=2))
    styles.add(ParagraphStyle(name='AccountingHead', parent=styles['AccountingCell'], textColor=colors.white))

    def p(value, style='AccountingCell'):
        return Paragraph(escape(str(value)), styles[style])

    def money(value):
        return f'{value:,.2f}'.replace(',', ' ').replace('.', ',') + ' €'

    keys = ['ca', 'commercial'] + (['admin', 'aleo'] if admin else [])
    headings = ['CA Aléo', 'Commission commerciale'] + (['Admin 10 %', 'Solde Aléo'] if admin else [])

    def table(label, entries):
        data = [[p(label, 'AccountingHead')] + [p(h, 'AccountingHead') for h in headings]]
        for name, totals in entries:
            data.append([p(name)] + [p(money(totals[key]) + (' *' if totals['pending'] and key in ('commercial', 'aleo') else ''),
                                        'AccountingMoney') for key in keys])
        data.append([p('TOTAL')] + [p(money(summary['total'][key]) + (' *' if summary['total']['pending'] and key in ('commercial', 'aleo') else ''),
                                     'AccountingMoney') for key in keys])
        widths = [doc.width * .28] + [doc.width * .72 / len(keys)] * len(keys)
        result = Table(data, colWidths=widths, repeatRows=1, hAlign='LEFT')
        result.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#173750')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -2), [colors.white, colors.HexColor('#F2F6F8')]),
            ('BACKGROUND', (0, -1), (-1, -1), colors.HexColor('#DCEAEF')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 6), ('BOTTOMPADDING', (0, 0), (-1, -1), 6)]))
        return result

    story = [p('ALÉO CONSEILS', 'Heading2'), p('Récapitulatif des commissions', 'Title'),
             p(period, 'Heading2'), p(scope), Spacer(1, 10),
             p('Période basée sur la date du revenu enregistré. Montants en euros.'),
             p('CA Aléo : montant après retenue fournisseur, avant commissions.')]
    if admin:
        story += [p('Commission admin de 10 % hors dossiers admin et Julien, arrondie au centime par revenu.'),
                  p('Solde Aléo : CA Aléo moins commissions commerciales et commission admin.')]
    if summary['total']['pending']:
        story += [p(f"* {summary['total']['pending']} revenu(s) sans taux commercial : totaux de commissions commerciales"
                    + (' et de solde Aléo incomplets. Les dossiers admin et Julien restent exonérés.' if admin else ' incomplets.'))]
    if not rows:
        story.append(p('Aucun revenu enregistré pour cette période.'))
    story += [Spacer(1, 14), p('Récapitulatif par commercial', 'Heading2'),
              table('Commercial', [(person['name'], person['totals']) for person in summary['people']])]
    if month is None:
        zero = dict(ca=0, commercial=0, admin=0, aleo=0, pending=0)
        story += [Spacer(1, 16), p('Récapitulatif mensuel', 'Heading2'),
                  table('Mois', [(MONTHS[m - 1], summary['months'].get(m, zero)) for m in range(1, 13)])]
    story += [Spacer(1, 12), p('Document récapitulatif destiné à la comptabilité. Ne vaut ni facture ni preuve de règlement.')]

    def footer(canvas, document):
        canvas.drawImage(ALEO_LOGO, 30, A4[1]-58, width=124, height=48, preserveAspectRatio=True)
        canvas.setFont('Helvetica', 8)
        canvas.drawString(30, 20, f'Aléo Conseils | Édité le {date.today():%d/%m/%y}')
        canvas.drawRightString(A4[0] - 30, 20, f'Page {document.page}')

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    stream.seek(0)
    return stream
