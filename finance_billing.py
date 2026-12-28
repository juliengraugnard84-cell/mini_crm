"""Read-only monthly calls for invoicing. HTML and PDF share one presentation model."""
from calendar import monthrange
from datetime import date
from decimal import Decimal
from hashlib import sha256
from io import BytesIO
from finance_exports import ALEO_LOGO
from xml.sax.saxutils import escape

from commission_statements import ENERGIES
from finance_core import shifted, summarize

MONTHS = ('Janvier', 'Février', 'Mars', 'Avril', 'Mai', 'Juin', 'Juillet',
          'Août', 'Septembre', 'Octobre', 'Novembre', 'Décembre')
HEADERS = ('Commercial', 'Client', 'Fournisseur', 'Énergie', 'Référence contrat / PDL / PCE',
           'CA généré', 'Taux', 'Commission', 'À facturer HT')


def euro(value):
    return f'{value:,.2f}'.replace(',', ' ').replace('.', ',') + ' €'


def team_recap(rows):
    """Use only the stored admin share of each distinct revenue on this report."""
    totals = summarize(rows)
    shares = {r['revenue_id']: r.get('team_amount') for r in rows}
    people = {}
    for row in rows:
        if row['category'] == 'team':
            shares[row['revenue_id']] = row['amount']
        else:
            people.setdefault(row['beneficiary'], []).append(row)
    admin = ('À vérifier' if None in shares.values() else euro(sum(shares.values(), Decimal(0))))
    labels = [('CA Aléo', euro(totals['ca'])), ('CA commerciaux', euro(totals['clients'])), ('CA admin', admin)]
    headers = ('Commercial', 'CA généré', 'Commission', 'Décommission', 'Régularisation', 'Déjà facturé', 'À facturer HT')
    lines = []
    for name in sorted(people, key=str.casefold):
        amounts = summarize(people[name])
        billed = sum(r['billed'] for r in people[name])
        lines.append((name, euro(amounts['ca']), euro(amounts['clients']), euro(-amounts['clawback']),
                      euro(amounts['regularization']), euro(-billed), euro(amounts['to_invoice'])))
    return dict(headers=headers, lines=lines, labels=labels)


def detail(row):
    rate = row['commission_rate']
    cells = (row['beneficiary'], row['client_name'] or '—', row['supplier_name'] or '—',
             ENERGIES.get(row['energy_type'], row['energy_type'] or '—'), row['reference'] or '—',
             euro(row['ca']), format(rate, 'f').replace('.', ',') + ' %' if rate is not None else '—',
             euro(row['amount']), euro(row['to_invoice']))
    changes = [label + ' ' + euro(amount) for label, amount in (
        ('Décommissionnement', -row['clawback']), ('Régularisation', row['regularization']),
        ('Déjà facturé', -row['billed'])) if amount]
    return cells, changes


def prepare(cur, user, args, load_rows):
    today = date.today()
    try:
        month = date(int(args.get('year', today.year)), int(args.get('month') or today.month), 1)
        production = shifted(month, -2)
        uid = int(args['beneficiary']) if args.get('beneficiary') else None
    except (ValueError, OverflowError):
        raise ValueError('Mois, année ou commercial invalide.')
    cur.execute("SELECT id, username FROM users WHERE role='commercial' ORDER BY lower(username), id")
    choices = {r['id']: r['username'] for r in cur.fetchall()}
    if uid is not None and uid not in choices:
        raise ValueError('Commercial indisponible.')
    cur.execute("""SELECT min(signed_on) AS first, max(signed_on) AS last FROM revenus
                   WHERE signed_on IS NOT NULL""")
    span = cur.fetchone()
    first = shifted(span['first'], 2).year if span['first'] else today.year
    last = shifted(span['last'], 2).year if span['last'] else today.year
    years = range(max(last, today.year + 1, month.year), min(first, today.year, month.year) - 1, -1)
    cur.execute('SELECT * FROM finance_settings WHERE id=1')
    settings = dict(cur.fetchone())
    # No inherited dashboard filters. The configured forecast stays unchanged.
    rows = load_rows(cur, user, dict(basis='signature', year=production.year, month=production.month,
                                    beneficiary=uid, pending_billing='1'), settings, billing_sheet=True)
    by_user = {}
    for row in rows:
        by_user.setdefault(row['user_id'], []).append(row)
    groups = [dict(name=name, lines=[detail(row) for row in by_user[key]],
                   subtotal=euro(summarize(by_user[key])['to_invoice']))
              for key, name in choices.items() if key in by_user]
    totals = summarize(rows)
    metrics = [('CA généré', euro(totals['ca'])), ('Commissions', euro(totals['amount'])),
               ('Décommissionnements', euro(-totals['clawback'])), ('Régularisations', euro(totals['regularization']))]
    if totals_billed := sum(row['billed'] for row in rows):
        metrics.append(('Déjà facturé', euro(-totals_billed)))
    metrics.append(('À facturer HT', euro(totals['to_invoice'])))
    end = production.replace(day=monthrange(production.year, production.month)[1])
    sheet = dict(month=month, months=MONTHS, uid=uid, scope=choices.get(uid, 'Équipe globale'),
                 label=f'{MONTHS[month.month-1]} {month.year}', payment=f'Paiement prévu le {month:%d/%m/%y}',
                 production=f'{MONTHS[production.month-1]} {production.year} · du {production:%d/%m/%y} au {end:%d/%m/%y}',
                 headers=HEADERS, metrics=metrics, groups=groups, total=metrics[-1][1],
                 recap=team_recap(rows) if uid is None else None)
    sheet['version'] = sha256(repr(sheet).encode()).hexdigest()
    return sheet, choices, years


def export_pdf(sheet):
    from reportlab.lib.colors import HexColor
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle, Spacer, KeepTogether

    stream = BytesIO()
    doc = SimpleDocTemplate(stream, pagesize=landscape(A4), leftMargin=28, rightMargin=28,
                            topMargin=76, bottomMargin=29, title='Appel à facturation', author='Aléo Conseils')
    navy, blue, pale = map(HexColor, ('#152F50', '#075F78', '#EDF5F8'))

    def page(canvas, doc):
        canvas.drawImage(ALEO_LOGO, 30, 522, width=145, height=56, preserveAspectRatio=True, mask='auto')
        canvas.setFillColor(navy)
        canvas.setFont('Helvetica-Bold', 15)
        canvas.drawRightString(807, 552, 'Appel à facturation  /  ' + sheet['label'])
        canvas.setFont('Helvetica', 10)
        canvas.drawRightString(807, 533, 'Production · ' + sheet['production'] + '   |   ' + sheet['payment'])
        canvas.setStrokeColor(blue)
        canvas.line(34, 520, 807, 520)
        canvas.setFont('Helvetica', 8)
        canvas.drawString(34, 21, 'Aléo Conseils   /   Commissions HT')
        canvas.drawRightString(807, 21, f'Page {doc.page}')

    def p(value, size=9, bold=False, color=navy, right=False):
        return Paragraph(escape(str(value)), ParagraphStyle('billing', fontSize=size, leading=size+3,
                         fontName='Helvetica-Bold' if bold else 'Helvetica', textColor=color,
                         alignment=2 if right else 0))

    metrics = sheet['metrics']
    summary = Table([[p(k, 9) for k, v in metrics], [p(v, 12, True, blue) for k, v in metrics]],
                    colWidths=[773/len(metrics)]*len(metrics))
    summary.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), pale)]))
    story = [p(sheet['scope'], 16, True), Spacer(1, 6), summary, Spacer(1, 8)]
    for group in sheet['groups']:
        data = [[p(group['name'], 11, True, blue)],
                [p(h, 8, True, HexColor('#FFFFFF'), i >= 5) for i, h in enumerate(HEADERS)]]
        style = [('TOPPADDING', (0, 0), (-1, -1), 2), ('BOTTOMPADDING', (0, 0), (-1, -1), 2),
                 ('SPAN', (0, 0), (-1, 0)), ('BACKGROUND', (0, 1), (-1, 1), navy),
                 ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'), ('LINEBELOW', (0, 2), (-1, -1), .5, pale)]
        for cells, changes in group['lines']:
            data.append([p(v, 8, i == 8, navy, i >= 5) for i, v in enumerate(cells)])
            if changes:
                idx = len(data)
                style.extend([('SPAN', (0, idx), (-1, idx)), ('NOSPLIT', (0, idx-1), (-1, idx))])
                data.append([p('   /   '.join(changes), 8, True, HexColor('#92451A'), True)])
        data.append([p('Sous-total · ' + group['name'], 9, True)] + ['']*7 + [p(group['subtotal'], 9, True, blue, True)])
        style.extend([('SPAN', (0, -1), (-2, -1)), ('BACKGROUND', (0, -1), (-1, -1), pale)])
        story.extend([Table(data, colWidths=[88, 110, 93, 73, 91, 83, 53, 87, 95],
                            repeatRows=2, style=TableStyle(style)), Spacer(1, 8)])
    if not sheet['groups']:
        story.append(p('Aucun montant à facturer pour cette période.'))
    closing = [p('Total général HT     ' + sheet['total'], 13, True, blue, True)]
    if sheet['recap']:
        summary = sheet['recap']
        if summary['lines']:
            data = [[p(h, 9, True, HexColor('#FFFFFF'), i > 0) for i, h in enumerate(summary['headers'])]]
            data.extend([p(v, 9, i in (0, 6), navy, i > 0) for i, v in enumerate(line)] for line in summary['lines'])
            table = Table(data, colWidths=[143]+[105]*6, repeatRows=1, style=TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), navy), ('ROWBACKGROUNDS', (0, 1), (-1, -1), [pale, HexColor('#FFFFFF')])]))
            story.append(KeepTogether([p('Commissions par commercial', 11, True, blue), Spacer(1, 6), table, Spacer(1, 10)]))
        recap = Table([[p(k, 10, True) for k, v in summary['labels']],
                       [p(v, 12, True, blue) for k, v in summary['labels']]], colWidths=[773/3]*3)
        recap.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), pale)]))
        closing.extend([Spacer(1, 8), p('Équipe · CA et commissions avant ajustements', 10, True),
                        Spacer(1, 6), recap])
    story.append(KeepTogether(closing))
    doc.build(story, onFirstPage=page, onLaterPages=page)
    stream.seek(0)
    return stream
