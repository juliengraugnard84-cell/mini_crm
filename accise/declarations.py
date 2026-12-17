"""Prepare values for the reviewed 2026 maps. All decisions stay with the administrator."""
from collections import defaultdict
from datetime import date
from decimal import Decimal as D, ROUND_HALF_UP
import re
from . import cerfa_pdf as pdf
from .domain import text

CORRECTIONS = dict(adresse='Adresse du siège',naf='Code APE vérifié',representant='Nom et qualité du représentant')
PROVIDER = dict(fournisseur='Fournisseur',siren_fournisseur='SIREN fournisseur',contrat='Référence du contrat',
                facturation='Établissement de facturation',siren_facturation='SIREN de facturation')
MODELS = {'industrie':('E08','E09','E10','E23','E24','E25'),
          'international':('E11','E12','E13','E30'),'metallurgie':('E01',),
          'electrolyse':('E01',),'chimie':('E01',),'mineraux':('E02',)}
COLS = ('cloture','pdl','siret','naf','reduit','exonere','volume','part','due','payee',
        'solde','zd','zp','zs','intensite','option','va','mwh','ratio')


def fmt(v):
    return format(D(v),'f')


def day(value):
    return date.fromisoformat(str(value)).strftime('%d/%m/%Y')


def numeric(s,places):
    if not re.fullmatch(r'[0-9]{1,10}(?:[.,][0-9]{1,'+str(places)+'})?',s):
        raise ValueError('Montant de majoration absent ou incorrect. Un zéro doit être explicite.')
    return D(s.replace(',','.'))


def group(study):
    groups = defaultdict(list)
    for x in study['resultat']['lignes']:
        groups[(x['pdl'],x['regle'])].append(x)
    return [dict(pdl=pdl,regle=code,lignes=sorted(lines,key=lambda v:v['debut']),
                 modele=study['sources']['regles'][code]['definition']['modele'])
            for (pdl,code),lines in sorted(groups.items())]


def prepare(case,study,form,kinds,sites):
    result = study['resultat']
    if study['simulation'] or result.get('statut')!='Éligibilité démontrée' or result.get('potentiel') is None:
        raise ValueError('Une étude confirmée avec éligibilité démontrée est requise.')
    rows = result['lignes']
    if not rows or any(not x['limite'] or x['limite']<str(date.today()) or x['expire'] for x in rows):
        raise ValueError('Contrôlez les délais et reprenez l’étude sans les périodes prescrites.')
    invoices = study['sources']['invoices']
    if sorted(x['controle'] for x in invoices)!=sorted(x['controle'] for x in rows):
        raise ValueError('Lignes hors demande à rapprocher avant préremplissage.')
    if any(D(x['mwh'])!=D(x['eligible']) or any(D(x[k]) for k in ('avoir','deja','ajustement')) for x in rows):
        raise ValueError('Affectation partielle, correction ou remboursement antérieur à instruire séparément.')
    if study['sources'].get('adjustments'):
        raise ValueError('Une régularisation antérieure nécessite une revue distincte.')
    if not re.fullmatch('[0-9]{9}',case['siren'] or ''):
        raise ValueError('SIREN manquant ou invalide dans le dossier.')
    a,b=study['debut'],study['fin']
    info=dict(etude=study['id'],nom=case['entreprise'],siren=case['siren'],cloture=day(b),
              periode=day(a)+' – '+day(b),mois=str((b.year-a.year)*12+b.month-a.month+1),
              entreprise='/1',groupes=[],electricite='/Yes',mwh=result['mwh'])
    for k in CORRECTIONS:
        info[k]=text(form.get(k),k!='representant' or 'ATT' in kinds)
    if not re.fullmatch(r'[0-9]{2}\.?[0-9]{2}[A-Za-z]',info['naf']):
        raise ValueError('Vérifiez le code APE.')
    groups=group(study)
    if len({g['pdl'] for g in groups})!=len(groups):
        raise ValueError('Plusieurs régimes sur un compteur. Vérifiez la ventilation avec le déclarant.')
    if 'TIC' in kinds and len(groups)>2:
        raise ValueError('Plus de deux cadres compteur. Utilisez la fiche de télédéclaration pour la saisie des cadres supplémentaires.')
    totals=defaultdict(D)
    for x in rows:
        totals[x['siret']]+=D(x['mwh'])
    for n,g in enumerate(groups):
        line=g['lignes'][0]
        site=sites.get(line['siret'])
        if not site or not line['siret'].startswith(case['siren']):
            raise ValueError('SIRET incompatible avec le périmètre.')
        prefix=str(n)+'_'
        code=form.get(prefix+'code','')
        if code not in MODELS.get(g['modele'],()):
            raise ValueError('Sélectionnez le code officiel du motif applicable.')
        # Compare the approved rule with the labels printed on this specific millésime.
        threshold={'E08':'6.75','E09':'3.375','E10':'0.5','E11':'6.75','E12':'3.375',
                   'E13':'0.5','E23':'0.5','E24':'2.25','E25':'6.75','E30':'0.5'}.get(code)
        definition=study['sources']['regles'][g['regle']]['definition']
        if threshold and (D(definition.get('seuil') or 0)!=D(threshold) or
                          not result['ratios'].get(g['regle'])):
            raise ValueError('Le motif sélectionné ne correspond pas au seuil de la règle validée.')
        if any((code in ('E08','E09','E10','E11','E12','E13') and x['fin']>='2026-01-01') or
               (code in ('E23','E24','E25','E30') and x['debut']<'2026-01-01') for x in g['lignes']):
            raise ValueError('Motif incompatible avec la période de consommation.')
        if 'ERA' in kinds and len(g['lignes'])>12:
            raise ValueError('Plus de douze lignes ERA. Regroupement à vérifier manuellement.')
        for j,x in enumerate(g['lignes'],1):
            if D(x['mwh']).as_tuple().exponent < -3 and D(x['mwh'])!=D(x['mwh']).quantize(D('.001')):
                raise ValueError('Ventilation MWh à contrôler au kWh.')
            if D(x['supportee'])!=D(x['facturee']):
                raise ValueError('Taxe supportée et facturée à rapprocher avant report.')
            if D(x['supportee'])-D(x['du'])!=D(x['solde']) or (
                    D(x['tarif'])*D(x['eligible'])).quantize(D('.01'),rounding=ROUND_HALF_UP)!=D(x['du']):
                raise ValueError('Écart entre le volume, le tarif, le montant dû et le solde de la ligne.')
            if x['debut']<'2025-08-01'<=x['fin']:
                raise ValueError('Scindez la période au changement de majoration ZNI.')
            for k in ('zd','zp'):
                x[k]=fmt(numeric(form.get(prefix+k+str(j),''),2)) if x['fin']>='2025-08-01' else '0'
            x['zs']=fmt(D(x['zd'])-D(x['zp']))
        values={dst:fmt(sum(D(x[src]) for x in g['lignes'])) for dst,src in
                [('eligible','eligible'),('due','du'),('payee','supportee'),('zd','zd'),('zp','zp'),('zs','zs')]}
        exempt=code in ('E01','E02')
        g.update(values,code=code,site=site['nom']+' '+site['adresse'],siret=line['siret'],
                 adresse_site=site['adresse'],volume=fmt(totals[line['siret']]),part='100',
                 solde=fmt(D(values['due'])-D(values['payee'])),naf=info['naf'],
                 reduit='' if exempt else code,exonere=code if exempt else '',
                 intensite='/2',option='',va='',ratio='')
        if 'ATT' in kinds:
            if form.get(prefix+'usage_actuel')!='oui':
                raise ValueError('Confirmez les justificatifs actuels pour chaque attestation.')
            for k in PROVIDER:
                g[k]=text(form.get(prefix+k),True)
                if k.startswith('siren') and not re.fullmatch('[0-9]{9}',g[k]):
                    raise ValueError('SIREN fournisseur à vérifier.')
            if code not in pdf.TYPES['ATT']['motifs']:
                raise ValueError('Motif absent du millésime de l’attestation.')
        ratio=result['ratios'].get(g['regle'])
        if ratio:
            g.update(intensite='/1',option='/1',va=fmt(ratio['va']),
                     ratio=fmt(D(ratio['ratio']).quantize(D('.01'),rounding=ROUND_HALF_UP)))
        info['groupes'].append(g)
    info.update(solde=fmt(sum(D(g['solde']) for g in groups)),solde_zni=fmt(sum(D(g['zs']) for g in groups)))
    if -D(info['solde'])!=D(result['potentiel']):
        raise ValueError('Écart avec le solde de l’étude. Reprendre le rapprochement.')
    if 'VA' in kinds:
        ratios=result['ratios']
        if not ratios or len({(r['va'],r['ratio']) for r in ratios.values()})!=1:
            raise ValueError('Aucun calcul de VA unique et confirmé.')
        if form.get('origine') not in pdf.TYPES['VA']['origine']:
            raise ValueError('Précisez la source du chiffre d’affaires.')
        ratio=next(iter(ratios.values()))
        info.update(study['parametres']['compta'])
        info.update(origine=form['origine'],H=fmt(sum(D(info[k]) for k in 'BCDEFG')),
                    J=fmt(ratio['va']),K=info['mwh'],L=fmt(D(ratio['ratio']).quantize(D('.01'),rounding=ROUND_HALF_UP)))
        if D(info['J'])!=D(info['A'])-D(info['H'])+D(info['I']):
            raise ValueError('VA incohérente avec les postes.')
    return info


def outputs(info,m):
    kind=m['kind']
    base={field:info.get(key,'') for key,field in m['fields'].items()}
    if kind=='VA':
        base[m['origine'][info['origine']]]=info['A']
        yield 'VA',base
    if kind=='TIC':
        for i,g in enumerate(info['groupes']):
            vals={**info,**g}
            base.update({field:vals[k] for k,field in zip(COLS,m['blocs'][i].split(),strict=True)})
        yield 'TIC',base
    for i,g in enumerate(info['groupes'],1):
        if kind=='ATT':
            vals={**info,**g}
            values={field:vals[key] for key,field in m['fields'].items()}
            values[m['motifs'][g['code']]]='/1'
            values['a4' if g['exonere'] else 'a5']='100'
            yield 'ATT-'+str(i),values
        if kind=='ERA':
            col=m['colonnes'][g['code']]
            v=dict(base,a4=g['adresse_site'],a5=g['pdl'],TA=g['eligible'],TAb=g['eligible'])
            if g['exonere']:
                v['ldcm1']='E01 Double usage' if g['code']=='E01' else 'E02 Fabrication de produits minéraux non métalliques'
            v['T'+col]=g['eligible']
            for j,x in enumerate(g['lignes'],1):
                for k,raw in [(2*j-1,x['debut']),(2*j,x['fin'])]:
                    v['date'+str(k)]=v['date'+str(k)+'b']=day(raw)
                for key,val in {'A':x['mwh'],col:x['eligible'],'AN':x['du'],'AO':x['du'],
                                'AP':x['supportee'],'AQ':fmt(-D(x['solde'])),'AR':x['zd'],
                                'AS':x['zp'],'AT':x['zs']}.items():
                    v[key+str(j)]=val
                v['A'+str(j)+'b']=x['mwh']
            v.update(TAN=g['due'],TAO=g['due'],TAP=g['payee'],TAR=g['zd'],TAS=g['zp'],
                     TAQ=g['solde'],TAT=g['zs'],ACC1=g['solde'],ACC2=g['zs'],
                     a6='100' if g['exonere'] else '0',a7='100' if g['reduit'] else '0')
            yield 'ERA-'+str(i),v
