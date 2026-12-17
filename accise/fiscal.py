"""Deterministic, restricted model. No expression interpreter and no automatic legal approval."""
from datetime import date
from decimal import Decimal as D, ROUND_CEILING, ROUND_HALF_UP, localcontext
import re
from urllib.parse import urlsplit

ENGINE = 'exercice-1'
CIBS = 'https://www.legifrance.gouv.fr/codes/section_lc/LEGITEXT000044595989/LEGISCTA000044598327/2026-08-20/'
HISTORY = 'https://www.impots.gouv.fr/sites/default/files/media/1_metier/2_professionnel/mrrpr/codif_electricite-20250827.pdf'
VA = 'https://www.impots.gouv.fr/sites/default/files/formulaires/2040-tic-va-e-sd/2026/2040-tic-va-e-sd_5375.pdf'
CLAIM = 'https://www.impots.gouv.fr/accises-sur-les-energies-consommateurs-denergie'
ERA = 'https://www.impots.gouv.fr/sites/default/files/formulaires/2040-tic-era-e-sd/2026/2040-tic-era-e-sd_5393.pdf'
SOURCES = {'CIBS au 20 août 2026':CIBS,'Tarifs historiques':HISTORY,'Notice VA 2026':VA,
           'Douanes · historique 2021':'https://www.legifrance.gouv.fr/loda/article_lc/LEGIARTI000043811132/2021-05-05',
           'Réclamation':CLAIM,'Notice ERA 2026':ERA}
NORMAL = [
    ('2023-02-01','2024-01-31','1','0.50','0.50'),
    ('2024-02-01','2025-01-31','21','20.50','20.50'),
    ('2025-02-01','2025-07-31','33.70','26.23','22.50'),
    ('2025-08-01','2026-01-31','29.98','25.79','25.79'),
    ('2026-02-01','2026-07-31','30.85','26.58','26.58')]
# Historical documentation only. Never used to infer the amount actually borne.
MODELS = {
    'industrie':'Activité industrielle · intensité en valeur ajoutée',
    'international':'Exposition à la concurrence internationale',
    'metallurgie':'Procédé métallurgique direct',
    'electrolyse':'Électrolyse directe',
    'mineraux':'Produits minéraux non métalliques',
    'chimie':'Réduction chimique directe',
    'autre':'Autre régime · expertise obligatoire'}
CRITERIA = dict(activite='Activité réelle, secteur et caractère industriel requis',
                perimetre='Périmètre, exercice et compteurs justifiés',
                usage='Procédé, usage direct et volumes affectés',
                cumul='Non-cumul, exonérations et tarifs déjà appliqués',
                preuves='Justificatifs, factures et paiements rapprochés',
                delai='Fait générateur, démarches antérieures et exceptions vérifiés',
                methode='Méthode, arrondis, régularisations et ventilation confirmés')
LEDGER = dict(A='Chiffre d’affaires de référence',B='Marchandises',C='Matières et approvisionnements',
              D='Autres achats et charges externes',E='Redevances de brevets et licences',
              F='Intérêts et charges assimilées',G='Charges nettes sur cessions de titres',
              I='Cotisations à réintégrer')
STATES = dict(brouillon='Brouillon',verification='À vérifier',valide='Validée',archive='Archivée')
FIELDS = dict(titre='Intitulé',article='Texte et articles',url='Source officielle du régime',
              debut='Premier jour',fin='Dernier jour',controle='Dernière vérification',
              conditions='Conditions et justificatifs',exceptions='Exceptions et non-cumul',
              modalites='Modalités, périodes, formulaires et régularisations',
              tarif='Tarif cible €/MWh hors ZNI',reference='Référence intensité €/MWh',
              seuil='Minimum inclus %',plafond='Maximum exclu %',annees='Années après le fait générateur',
              source_delai='Source officielle du délai',source_calcul='Source officielle du calcul',
              archive='Référence interne de la copie datée des sources et des cas de validation',
              sha256='Empreinte SHA-256 du dossier de validation')
EVENTS = dict(facture='Émission de la facture',paiement='Paiement justifié',
              autre='Autre fait documenté',manuel='Expertise de la prescription')
FORMULA = 'J = A − (B + C + D + E + F + G) + I. Intensité = MWh × référence × 100 / J.'
BALANCE = 'Solde = taxe supportée + régularisation signée − avoir − remboursement antérieur − MWh éligibles × tarif.'
INCOMPLETE = 'Dossier incomplet'
REVIEW = 'Analyse réglementaire complémentaire nécessaire'
POSSIBLE = 'Éligibilité potentielle'
YES = 'Éligibilité démontrée'
NO = 'Non-éligibilité démontrée'


def examples():
    # Candidates, never database rules.
    for name,low,high,rate in [('Grand consommateur','0.5','2.25','5.5'),
                               ('Électro-sensible','2.25','6.75','3'),
                               ('Électro-intensif','6.75','','0.5')]:
        yield dict(titre=name+' 2026',modele='industrie',debut='2026-01-01',fin='2026-12-31',
                   seuil=low,plafond=high,tarif=rate,reference='22.5',url=CIBS,source_calcul=VA,
                   article='CIBS L.312-44, 44-1, 45-1, 65 et 71',source_delai=CLAIM)
    for k,article in [('metallurgie','66'),('electrolyse','66'),('chimie','66'),('mineraux','67')]:
        yield dict(titre=MODELS[k],modele=k,article='CIBS L.312-64 et L.312-'+article,
                   url=CIBS,tarif='0',source_calcul=ERA,source_delai=CLAIM)
    for code,minimum,ceiling in [('E08','6.75',''),('E09','3.375','6.75'),('E10','0.5','3.375')]:
        yield dict(titre=code+' · industrie 2025',modele='industrie',debut='2025-02-01',
                   fin='2025-12-31',seuil=minimum,plafond=ceiling,tarif='0.5',url=HISTORY,
                   article='CIBS L.312-65 et 71 · vérifier la version 2025',source_delai=CLAIM,
                   source_calcul='https://www.impots.gouv.fr/sites/default/files/formulaires/2040-tic-va-e-sd/2025/2040-tic-va-e-sd_5210.pdf')


def decimal(value, signed=False):
    s = str(value).strip().replace(',','.')
    if not re.fullmatch(r'-?[0-9]{1,14}(?:\.[0-9]{1,9})?',s) or (not signed and D(s)<0):
        raise ValueError('Montant ou quantité à vérifier. Utilisez des chiffres sans séparateur de milliers.')
    return D(s)


def official(url):
    try:
        parts = urlsplit(url)
        return parts.scheme=='https' and parts.netloc in (
            'legifrance.gouv.fr','www.legifrance.gouv.fr','impots.gouv.fr','www.impots.gouv.fr',
            'bofip.impots.gouv.fr','www.douane.gouv.fr','eur-lex.europa.eu') and len(parts.path)>1
    except ValueError:
        return False


def definition(form):
    data = {k:form.get(k,'').strip() for k in (*FIELDS,'modele','fait')}
    if any(len(x)>3000 or '\x00' in x for x in data.values()):
        raise ValueError('Champ trop long ou invalide.')
    if data['modele'] not in MODELS or data['fait'] not in EVENTS:
        raise ValueError('Régime ou fait générateur inconnu.')
    ratio = data['modele'] in ('industrie','international')
    required = set(FIELDS)-{'plafond','reference','seuil','annees','archive','sha256'}
    if ratio:
        required.update(('reference','seuil'))
    elif any(data[k] for k in ('reference','seuil','plafond')):
        raise ValueError('Ce modèle ne gère pas les seuils.')
    if data['fait']!='manuel':
        required.add('annees')
    if not all(data[k] for k in required):
        raise ValueError('Complétez la source, les modalités, les dates et les paramètres requis.')
    if form.get('statut') in ('verification','valide') and (
            not data['archive'] or not re.fullmatch('[a-fA-F0-9]{64}',data['sha256'])):
        raise ValueError('Indiquez le dossier de validation daté et son empreinte SHA-256.')
    if not all(official(data[k]) for k in ('url','source_delai','source_calcul')):
        raise ValueError('Une référence HTTPS officielle précise est nécessaire.')
    try:
        a,b,c = (date.fromisoformat(data[k]) for k in ('debut','fin','controle'))
        if not 1900<=a.year<=b.year<=2200 or a>b or c>date.today():
            raise ValueError
        data.update(debut=str(a),fin=str(b),controle=str(c))
    except ValueError:
        raise ValueError('Dates réglementaires invalides.') from None
    if data['annees'] and not re.fullmatch('[0-9]{1,2}',data['annees']):
        raise ValueError('Nombre d’années incorrect.')
    for k in ('tarif','reference','seuil','plafond'):
        if data[k]:
            data[k]=str(decimal(data[k]))
    if ratio and (not D(data['reference']) or not D(data['seuil']) or
                  data['plafond'] and D(data['plafond'])<=D(data['seuil'])):
        raise ValueError('Référence ou intervalle de seuils incorrect.')
    data['formule']=(FORMULA+' ' if ratio else '')+BALANCE
    return data


def intensity(ledger, mwh, rule):
    va = ledger['A']-sum(ledger[k] for k in 'BCDEFG')+ledger['I']
    if va<=0:
        return dict(va=va,probleme='VA nulle ou négative · traitement particulier à vérifier')
    ref,low = D(rule['reference']),D(rule['seuil'])
    num = mwh*ref*100
    minimum = (va*low/(100*ref)).quantize(D('0.001'),rounding=ROUND_CEILING)
    ok = num>=low*va and (not rule['plafond'] or num<D(rule['plafond'])*va)
    return dict(va=va,ratio=num/va,minimum=minimum,manque=max(D(0),minimum-mwh),
                ecart=num/va-low,atteint=bool(ok))


def deadline(rule, invoice, event):
    if rule['fait']=='manuel':
        return None
    value = invoice if rule['fait']=='facture' else event
    if not value:
        return None
    try:
        d = date.fromisoformat(value)
        if d>date.today() or d.year<1900:
            return None
        return date(d.year+int(rule['annees']),12,31)
    except ValueError:
        return None


def money(x):
    return x.quantize(D('0.01'),rounding=ROUND_HALF_UP)


def compare(inputs, candidates):
    """Screen every dated model independently. Never transfer evidence between regimes."""
    out = {}
    with localcontext() as ctx:
        ctx.prec = 48
        for code, row in candidates.items():
            rule = row['definition']
            lines = [i['ref'] for i in inputs['lignes']
                     if rule['debut']<=i['debut']<=i['fin']<=rule['fin']]
            if not lines:
                continue
            result = dict(version=row['version'],lignes=lines,article=rule['article'],
                          conditions=rule['conditions'],etat='Usage et justificatifs à vérifier')
            if rule['reference']:
                if all(inputs['compta'].get(k) not in ('',None) for k in LEDGER):
                    check = intensity({k:D(v) for k,v in inputs['compta'].items()},
                                      D(inputs['mwh'])+D(inputs['supplement']),rule)
                    result.update(check)
                    result['etat'] = check.get('probleme') or (
                        'Tranche atteinte, autres conditions à vérifier' if check['atteint'] else
                        'Hors tranche selon les données saisies')
                else:
                    result['etat'] = 'VA à compléter'
            out[code] = result
    return out


def compute(inputs, rules, today):
    with localcontext() as ctx:
        ctx.prec=48
        return _compute(inputs,rules,today)


def _compute(inputs,rules,today):
    issues = list(inputs['issues'])
    results, checks = [], {}
    simulation = inputs['simulation']
    incomplete = any(v=='inconnu' for v in inputs['criteres'].values())
    if incomplete:
        issues.append('Conditions ou pièces non vérifiées')
    rejected = any(inputs['criteres'][k]=='non' for k in ('activite','usage','cumul'))
    if any(inputs['criteres'][k]=='non' for k in ('perimetre','preuves','delai','methode')):
        issues.append('Vérification complémentaire requise')
    if inputs['cloture']>=str(today):
        issues.append('Exercice non clos')
    total_mwh = D(inputs['mwh'])+D(inputs['supplement'])
    if not inputs['lignes']:
        issues.append('Aucune facture exploitable')
    for item in inputs['lignes']:
        rule = rules.get(item['regle'])
        if not rule or rule['modele']=='autre':
            issues.append('Règle absente ou méthode non prise en charge')
            continue
        if not rule['debut']<=item['debut']<=item['fin']<=rule['fin'] or item['debut'][:4]!=item['fin'][:4]:
            issues.append(item['ref']+' · ventiler la période avant calcul')
            continue
        if rule['reference'] and item['regle'] not in checks:
            if not all(inputs['compta'].get(k) not in ('',None) for k in LEDGER):
                issues.append('Postes de VA incomplets')
            else:
                check = intensity({k:D(v) for k,v in inputs['compta'].items()},total_mwh,rule)
                checks[item['regle']] = check
                if check.get('probleme'):
                    issues.append(check['probleme'])
                elif not check['atteint']:
                    rejected = True
        base_limit = deadline(rule,item['date'],item['evenement'])
        limit = base_limit
        if item.get('exception') or item.get('justification'):
            if not (item.get('exception') and item.get('justification') and item.get('visa')):
                issues.append(item['ref']+' · exception non documentée ou non validée')
            else:
                try:
                    limit = date.fromisoformat(item['exception'])
                    if limit.isoformat()<item['date'] or limit.year>2200:
                        raise ValueError
                except ValueError:
                    raise ValueError('Échéance exceptionnelle incorrecte.') from None
        if not limit:
            issues.append(item['ref']+' · prescription à instruire')
        qty,eligible = D(item['mwh']),D(item['eligible'])
        paid,credit,prior,adjust = (D(item[k]) for k in ('supportee','avoir','deja','ajustement'))
        if not 0<eligible<=qty or paid>D(item['facturee']) or paid<0:
            raise ValueError('Vérifiez la fraction éligible et la taxe supportée hors majoration.')
        normal = D(item['normal'])
        if paid>money(eligible*normal)+D('0.01') or D(rule['tarif'])>normal:
            issues.append(item['ref']+' · vérifier le tarif normal et la part de taxe supportée')
        due = money(eligible*D(rule['tarif']))
        balance = money(paid+adjust-credit-prior-due)
        expired = limit is not None and limit<today
        if balance<0:
            issues.append(item['ref']+' · solde négatif, rapprochement nécessaire')
        results.append(dict(**item,du=due,solde=balance,limite=str(limit) if limit else '',
                            limite_initiale=str(base_limit) if base_limit else '',
                            expire=expired,tarif=rule['tarif']))
    if len({r['modele'] for r in rules.values()})>1:
        issues.append('Plusieurs régimes · vérifier les périmètres et le non-cumul')
    if len(rules)>1 and rejected:
        issues.append('Revoir séparément les conditions de chaque tranche')
    if issues:
        status = INCOMPLETE if incomplete or not inputs['lignes'] else REVIEW
    elif simulation or not inputs['confirme']:
        status = POSSIBLE if not rejected else REVIEW
    else:
        status = NO if rejected else YES
    open_total = sum((x['solde'] for x in results if not x['expire']),D(0))
    summaries = {}
    if status==YES:
        for x in results:
            if not x['expire']:
                for label in ('Année '+x['debut'][:4],'Établissement '+x['siret'],'PDL '+x['pdl']):
                    summaries[label]=summaries.get(label,D(0))+x['solde']
    return dict(lignes=results,ratios=checks,statut=status,alertes=sorted(set(issues)),mwh=total_mwh,
                regroupements=summaries,
                potentiel=open_total if status==YES else None,
                hypothese=open_total if simulation and not rejected and not issues else None,
                prescrit=sum((x['solde'] for x in results if x['expire']),D(0)) if not issues else None)


def scenario(form):
    """Independent arithmetic using only explicit hypotheses, no rule or deadline."""
    va,volume,extra,ref,threshold,rate,paid = (decimal(form.get(k,'')) for k in
        ('va','volume','plus','repere','minimum','cible','paye'))
    if not va or not ref or not threshold:
        raise ValueError('VA, seuil et référence doivent être strictement positifs.')
    with localcontext() as ctx:
        ctx.prec=48
        qty = volume+extra
        ratio = qty*ref*100/va
        need = (va*threshold/(100*ref)).quantize(D('0.001'),rounding=ROUND_CEILING)
        return dict(ratio=ratio,ecart=ratio-threshold,minimum=need,manque=max(D(0),need-qty),
                    solde=money(paid-qty*rate) if qty*ref*100>=va*threshold else None)
