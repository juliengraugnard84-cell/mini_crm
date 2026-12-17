"""Reconciliation of confirmed data only, dates inclusive."""
from collections import defaultdict
from datetime import date, timedelta
from decimal import Decimal

DAY = timedelta(days=1)


def reconcile(rows, meters, years):
    alerts, gaps, accounts = [], [], []
    totals = defaultdict(lambda: [Decimal(0), Decimal(0)])
    grouped = defaultdict(list)
    duplicates = defaultdict(set)
    covered = defaultdict(list)
    books = defaultdict(list)
    blocked = set()

    def flag(row, message):
        alerts.append(f"Pièce {row['id']} · ligne {row['ligne']} — {message}")

    for r in rows:
        if r['statut'] != 'valide':
            continue
        v = r['saisie']
        if r['compta']:
            books[v['exercice']].append(r)
            accounts.append(r)
            continue
        if r['categorie'] in ('avoir','regularisation'):
            flag(r, 'Avoir ou régularisation à rapprocher séparément, hors cumul')
            continue
        meter = v['compteur']
        grouped[meter].append(r)
        if v.get('numero'):
            duplicates[(v['fournisseur'].casefold(), v['numero'].casefold(), meter)].add(r['id'])
        if v.get('estime'):
            flag(r,'Consommation estimée')
        if v.get('base'):
            energy = sum(Decimal(v.get(k) or 0) for k in ('reel','estime'))
            if energy != Decimal(v['base'])*1000:
                flag(r,'Assiette différente de la consommation')
            if v.get('taux') and v.get('taxe') and abs(
                    Decimal(v['base'])*Decimal(v['taux'])-Decimal(v['taxe'])) > Decimal('0.01'):
                flag(r,'Écart entre assiette × tarif et montant facturé')
        elif r['categorie']=='facture':
            flag(r,'Assiette de l’accise à documenter')

    for docs in duplicates.values():
        if len(docs)>1:
            blocked.update(docs)
            alerts.append('Doublon possible, pièces suspendues · '+', '.join(map(str,sorted(docs))))
    for yr in years:
        n = len(books[yr['id']])
        if n!=1:
            alerts.append(f"Exercice du {yr['debut']:%d/%m/%Y} · "+
                          ('liasse ou résultat à valider' if not n else 'plusieurs sources comptables à rapprocher'))
    if not years:
        alerts.append('Ajouter les exercices pour vérifier les périodes attendues.')
    if not meters:
        alerts.append('Aucun compteur renseigné.')

    for meter, group in grouped.items():
        group.sort(key=lambda r:r['saisie']['debut'])
        farthest = previous = None
        for r in group:
            v = r['saisie']
            if farthest and v['debut']<=farthest['saisie']['fin']:
                flag(r,f"Chevauchement avec la pièce {farthest['id']} · pièces suspendues")
                blocked.update((farthest['id'],r['id']))
            if not farthest or v['fin']>farthest['saisie']['fin']:
                farthest = r
            if previous:
                for key in ('fournisseur','titulaire'):
                    if v.get(key) and previous.get(key) and v[key].casefold()!=previous[key].casefold():
                        flag(r,'Changement de '+key)
            previous = v

    def add(group, label, values):
        total = totals[group,label]
        for j in (0,1):
            total[j] += values[j]

    for meter in meters:
        key = meter['id']
        for r in grouped[key]:
            if r['id'] in blocked:
                continue
            v = r['saisie']
            start, end = (date.fromisoformat(v[k]) for k in ('debut','fin'))
            if meter['debut'] and start<meter['debut'] or meter['fin'] and end>meter['fin']:
                flag(r,'Hors période du compteur · exclu')
                continue
            if r['categorie']=='facture':
                covered[key].append((start,end))
            else:
                flag(r,'Relevé sans justificatif de facturation')
            values = [Decimal(v.get(k) or 0) for k in ('reel','estime')]
            add('Entreprise','Ensemble du dossier',values)
            add('Établissement',meter['site']+' · '+meter['siret'],values)
            add('Compteur',meter['reference'],values)
            # Round cumulative shares so the last segment exactly balances the input.
            cursor = start
            used = [Decimal(0),Decimal(0)]
            while cursor<=end:
                stop = min(end, (cursor.replace(day=28)+4*DAY).replace(day=1)-DAY)
                for yr in years:
                    if cursor<yr['debut']<=stop:
                        stop = yr['debut']-DAY
                    if cursor<=yr['fin']<stop:
                        stop = yr['fin']
                cum = [x if stop==end else (x*((stop-start).days+1)/((end-start).days+1)).quantize(
                    Decimal('0.000000001')) for x in values]
                part = [a-b for a,b in zip(cum,used)]
                def split(same):
                    return part if same else [Decimal(0),sum(part)]
                add('Mois',cursor.strftime('%Y-%m'),split(start.replace(day=1)==end.replace(day=1)))
                add('Année',str(cursor.year),split(start.year==end.year))
                for yr in years:
                    if yr['debut']<=cursor<=yr['fin']:
                        add('Exercice',f"{yr['debut']} → {yr['fin']}",split(yr['debut']<=start and end<=yr['fin']))
                used, cursor = cum, stop+DAY
        if not covered[key]:
            alerts.append(meter['reference']+' · compteur sans facture validée cumulable')
        periods = [(y['debut'],y['fin']) for y in years]
        if not periods and meter['debut'] and meter['fin']:
            periods = [(meter['debut'],meter['fin'])]
        if not periods and covered[key]:
            periods = [(covered[key][0][0],covered[key][-1][1])]
        for a,b in periods:
            cursor = max(a,meter['debut'] or a)
            end = min(b,meter['fin'] or b)
            for x,y in covered[key]:
                if x>cursor and cursor<=end:
                    gaps.append((meter['reference'],cursor,min(end,x-DAY)))
                cursor = max(cursor,y+DAY)
            if cursor<=end:
                gaps.append((meter['reference'],cursor,end))
    return dict(totals=sorted(totals.items()), alerts=alerts, gaps=gaps, accounts=accounts)
