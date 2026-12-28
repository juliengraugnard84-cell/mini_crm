"""Financial rules shared by UI, invoices and exports. All amounts are Decimal."""
from calendar import monthrange
from collections import defaultdict
from datetime import date
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

CENT = Decimal('.01')
CATEGORIES = {'clients': 'Dossiers clients', 'team': 'Commissions dossiers commerciaux'}
ADJUSTMENTS = {'announced': 'Annoncée', 'disputed': 'Contestée', 'confirmed': 'Confirmée',
               'cancelled': 'Annulée', 'refunded': 'Remboursée', 'regularized': 'Régularisée'}


def finance_date(value):
    """Format database dates and ISO dates in immutable invoice snapshots."""
    if isinstance(value, str) and len(value) == 10:
        try:
            value = date.fromisoformat(value)
        except ValueError:
            return value
    return value.strftime('%d/%m/%y') if isinstance(value, date) else value


def money(value):
    try:
        value = Decimal(str(value).replace(' ', '').replace(',', '.'))
        if not value.is_finite() or abs(value) > Decimal('999999999999.99'):
            raise ValueError()
        return value.quantize(CENT, rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError('Montant invalide.')


def positive(value):
    result = money(value)
    if result <= 0:
        raise ValueError('Le montant doit être positif.')
    return result


def shifted(day, offset, target_day=1):
    index = day.year * 12 + day.month - 1 + int(offset)
    year, month = index // 12, index % 12 + 1
    return date(year, month, min(int(target_day), monthrange(year, month)[1]))


def schedule(signed, settings):
    if not signed:
        return None, None
    if isinstance(signed, str):
        signed = date.fromisoformat(signed[:10])
    return (shifted(signed, settings['billing_offset']),
            shifted(signed, settings['payment_offset']))


def period(args):
    try:
        year = int(args.get('year') or date.today().year)
        month = int(args['month']) if args.get('month') else None
        start = date.fromisoformat(args['start']) if args.get('start') else date(year, month or 1, 1)
        end = date.fromisoformat(args['end']) if args.get('end') else date(year, month or 12, monthrange(year, month or 12)[1])
        if end < start:
            raise ValueError()
        return start, end
    except (ValueError, TypeError, OverflowError):
        raise ValueError('Période invalide.')


def invoice_state(invoice, paid, today=None):
    if invoice['status'] != 'issued':
        return {'draft': 'Brouillon', 'cancelled': 'Annulée'}[invoice['status']]
    balance = money(invoice['total']) - money(paid)
    if balance == 0:
        return 'Réglée'
    if invoice['due_on'] < (today or date.today()):
        return 'En retard'
    return 'Partiellement réglée' if paid else 'En attente de règlement'


def summarize(rows):
    keys = ('amount', 'received', 'remaining', 'clawback', 'disputed', 'regularization', 'to_invoice')
    totals = {key: sum((money(r.get(key, 0)) for r in rows), Decimal('0')) for key in keys}
    totals['net'] = totals['amount'] - totals['clawback'] + totals['regularization']
    totals['ca'] = sum((money(r['ca']) for r in {r['revenue_id']: r for r in rows}.values()), Decimal('0'))
    totals['clients'] = sum((r['amount'] for r in rows if r['category'] == 'clients'), Decimal('0'))
    totals['team'] = sum((r['amount'] for r in rows if r['category'] == 'team'), Decimal('0'))
    return totals


def monthly_overview(rows, first, last, basis, sellers=()):
    """Attribute CA once to the signer, and commissions to their actual recipients."""
    field = {'accounting': 'date', 'signature': 'signed_on',
             'billing': 'billing_on', 'payment': 'payable_on'}[basis]
    names = set(sellers)
    amounts = defaultdict(lambda: defaultdict(Decimal))
    recipients = defaultdict(list)
    seen = set()
    for row in rows:
        recipients[row['beneficiary']].append(row)
        if row['revenue_id'] in seen:
            continue
        seen.add(row['revenue_id'])
        name = row['commercial'] or 'Non attribué'
        names.add(name)
        day = row[field]
        amounts[day.year, day.month][name] += money(row['ca'])
    names = sorted(names, key=str.casefold)
    months = []
    totals = [Decimal(0)] * len(names)
    for year in range(first.year, last.year + 1):
        for month in range(first.month if year == first.year else 1,
                           (last.month if year == last.year else 12) + 1):
            cells = [amounts[year, month][name] for name in names]
            totals = [a + b for a, b in zip(totals, cells)]
            months.append(dict(year=year, month=month, cells=cells, total=sum(cells)))
    return dict(names=names, months=months, totals=totals, total=sum(totals),
                recipients=[(name, summarize(items)) for name, items in
                            sorted(recipients.items(), key=lambda pair: pair[0].casefold())])
