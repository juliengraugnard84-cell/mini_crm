"""Annual dashboard revenue, using the same accounting date as the CA page."""
from decimal import Decimal

MONTHS = ('Janvier', 'Février', 'Mars', 'Avril', 'Mai', 'Juin',
          'Juillet', 'Août', 'Septembre', 'Octobre', 'Novembre', 'Décembre')
COLORS = ('#166b85', '#8256ad', '#bd5428', '#28835c', '#b13c74', '#576eb5')


def chart(series):
    values = [value for item in series for value in item['values']]
    low, high = min([Decimal(0), *values]), max([Decimal(0), *values])
    span = high - low or Decimal(1)
    def y(value):
        return round(220 - float((value - low) / span) * 190, 2)
    lines = []
    for index, item in enumerate(series):
        points = [dict(x=90 + month * 60, y=y(value), value=value, month=MONTHS[month])
                  for month, value in enumerate(item['values'])]
        lines.append(dict(name=item['name'], color=COLORS[index % len(COLORS)], points=points,
                          path=' '.join(f'{p["x"]},{p["y"]}' for p in points)))
    ticks = [dict(y=y(low + span * Decimal(i) / 4), value=low + span * Decimal(i) / 4) for i in range(5)]
    return dict(lines=lines, ticks=ticks)


def dashboard_revenue(conn, user, year):
    role = user.get('role')
    if role not in ('admin', 'commercial') or (role == 'commercial' and not user.get('username')):
        return None
    where, params = ['EXTRACT(YEAR FROM date)=%s'], [year]
    if role == 'commercial':
        where.append('commercial=%s')
        params.append(user['username'])
    with conn.cursor() as cur:
        cur.execute('''SELECT commercial, EXTRACT(MONTH FROM date)::integer AS month,
                       SUM(montant::numeric) AS amount FROM revenus WHERE ''' + ' AND '.join(where) +
                    ' GROUP BY commercial, EXTRACT(MONTH FROM date) ORDER BY commercial', tuple(params))
        rows = cur.fetchall()
    people, monthly = {}, [Decimal(0) for _ in range(12)]
    for row in rows:
        name = row['commercial'] or 'Non attribué'
        person = people.setdefault(name, [Decimal(0) for _ in range(12)])
        month, amount = row['month'] - 1, Decimal(str(row['amount']))
        person[month] += amount
        monthly[month] += amount
    salespeople = [dict(name=name, values=values, total=sum(values)) for name, values in sorted(people.items())]
    return dict(year=year, months=MONTHS, monthly=monthly, total=sum(monthly), people=salespeople,
                overall=chart([dict(name='CA global' if role == 'admin' else 'Mon CA', values=monthly)]),
                comparison=chart(salespeople))
