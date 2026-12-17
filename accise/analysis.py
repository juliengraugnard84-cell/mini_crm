"""Propositions documentaires uniquement. Aucun taux ou calcul fiscal."""
from datetime import datetime
from decimal import Decimal
import re

from .jobs import plain, SUPPLIERS

ENERGY = ('facture', 'avoir', 'regularisation', 'releve')
BOOKS = ('liasse', 'resultat', 'bilan', 'annexe')
DATES = dict(debut='Début inclus', fin='Fin incluse')
IDENTITY = dict(fournisseur='Fournisseur', titulaire='Raison sociale', siret='SIRET',
                client='N° client', contrat='N° contrat', numero='Facture ou avoir',
                date='Date de facture', pdl='PDL / PRM', adresse='Adresse de consommation',
                segment='Segment', **DATES)
ENERGY_NUM = dict(reel='Consommation réelle · kWh', estime='Estimation · kWh',
                  base='Assiette · MWh', taux='Tarif constaté · €/MWh',
                  taxe='Accise HT · €', ht='Total HT · €', ttc='Total TTC · €')
INVOICE = dict(**IDENTITY, **ENERGY_NUM, libelle='Libellé de taxe', exoneration='Exonération',
               reduction='Tarif réduit', regularisation='Régularisation', avoir='Avoir')
ACCOUNTS = {
    'FC 210':'Ventes de marchandises', 'FF 214':'Production vendue · biens',
    'FI 218':'Production vendue · services', 'FL':'Chiffre d’affaires net',
    'FM 222':'Production stockée', 'FN 224':'Production immobilisée',
    'FO 226':'Subventions d’exploitation', 'FQ 230':'Autres produits',
    'FS 234':'Achats de marchandises', 'FT 236':'Variation de stocks · marchandises',
    'FU 238':'Achats de matières premières', 'FV 240':'Variation de stocks · matières',
    'FW 242':'Autres achats et charges externes', 'GE 262':'Autres charges',
    'achats':'Autres achats', 'externes':'Charges externes',
}
LEDGER = dict(serie='Série', **DATES, **ACCOUNTS)
DATE = r'\b(?:\d{4}-\d\d-\d\d|\d{1,2}[./-]\d{1,2}[./-]\d{4})\b'
NUMBER = r'[-+−]?\(?\d{1,15}(?:[ \u00a0\u202f]\d{3}){0,4}(?:[.,]\d{1,9})?\)?'
QUANTITY = re.compile('('+NUMBER+r')\s*([mk]wh)\b')
TAX = re.compile(r'\b(?:cspe|ticfe|accise (?:sur )?(?:l.?)?electricite)\b')
OTHER = re.compile(r'\b(?:gaz|ticgn|cta|tva|turpe|cee|tcfe|tccfe|tdcfe)\b')
SUPPLIER = re.compile(r'\b(?:'+'|'.join(re.escape(plain(s)) for s in SUPPLIERS)+r')\b')
LABELS = {
    'fournisseur': r'fournisseur', 'titulaire':r'raison sociale|titulaire|client facture',
    'client':r'client', 'contrat':r'contrat', 'numero':r'facture|avoir',
    'adresse':r'adresse (?:du site|de consommation|de livraison)', 'segment':r'segment',
}
ACCOUNT_LABELS = ('ventes? de marchandises','production vendue.*biens','production vendue.*services',
                  'chiffres? d.affaires','production stockee','production immobilisee',
                  'subventions? d.exploitation','autres produits','achats de marchandises',
                  'variation de stocks?.*marchandises','achats de matieres',
                  'variation de stocks?.*matieres',r'(?:autres )?charges externes(?=.*\b(?:242|fw)\b)|autres achats et charges externes',
                  'autres charges(?! externes)','autres achats','(?:autres )?charges externes')
ACCOUNT_PATTERNS = [(codes, re.compile(r'\b(?:'+codes.lower().replace(' ','|')+r')\b')
                     if codes.isupper() else None, re.compile(label))
                    for codes,label in zip(ACCOUNTS,ACCOUNT_LABELS)]


def normalize(key, value):
    if not value:
        return ''
    if key in ('date','debut','fin'):
        for fmt in ('%d/%m/%Y','%Y/%m/%d'):
            try:
                day = datetime.strptime(re.sub('[.-]', '/', value), fmt).date()
            except ValueError:
                continue
            if 1900 <= day.year <= 2200:
                return day.isoformat()
        raise ValueError
    if key in ENERGY_NUM or key in ACCOUNTS:
        s = re.sub(r'\s','',value).replace('−','-').replace(',','.')
        if s.startswith('(') and s.endswith(')'):
            s = '-'+s[1:-1]
        if not re.fullmatch(r'[+-]?\d{1,15}(?:\.\d{1,9})?',s):
            raise ValueError
        return format(Decimal(s),'f')
    if key in ('siret','pdl'):
        value = re.sub(r'\s','',value)
        if not re.fullmatch(r'\d{14}',value):
            raise ValueError
    if len(value)>400:
        raise ValueError
    return value


def extract(pages, accounting=False):
    found = {}
    warnings = set()
    for page in pages:
        for i, line in enumerate(page['texte'].splitlines(),1):
            raw = line.strip()[:1200]
            text = plain(raw)
            if not text or not re.search('[a-z0-9]',text):
                continue

            def amount(value):
                try:
                    return Decimal(normalize('base',value))
                except ValueError:
                    warnings.add('Montant illisible · contrôle manuel requis')
                    return Decimal('NaN')

            def put(key, value, weak=False):
                try:
                    value = normalize(key, value)
                except ValueError:
                    warnings.add('Lecture incertaine · '+(LEDGER if accounting else INVOICE)[key])
                    return
                if key in found:
                    if value != found[key]['value']:
                        warnings.add('Plusieurs valeurs · '+(LEDGER if accounting else INVOICE)[key])
                        found[key]['weak'] = True
                    return
                found[key] = dict(value=value, raw=raw, page=page['page'], line=i,
                                  weak=weak or page['methode']=='ocr')

            dates = re.findall(DATE,text)
            if len(dates)>=2 and re.search(r'\b(?:du|periode|consommation|exercice)\b',text):
                put('debut',dates[0])
                put('fin',dates[1])
            elif dates:
                if re.search(r'debut|ouverture|ouvert le',text):
                    put('debut',dates[0])
                elif re.search(r'\bfin\b|cloture|clos le',text):
                    put('fin',dates[0])
                elif not accounting and 'facture' in text:
                    put('date',dates[0])
            if accounting:
                series = re.search(r'\b(205[02]|2033)\b',text)
                if series and re.search(r'liasse|dgfip|sd|2033[- ]?[ab]|^205[02]\b',text):
                    put('serie','2033' if series[1]=='2033' else '2050')
                if dates or 'cvae' in text or 'valeur ajoutee' in text:
                    continue
                for codes,pattern,label in ACCOUNT_PATTERNS:
                    ref = pattern.search(text) if pattern else None
                    match = label.search(text)
                    if ref and not match and text[:ref.start()].strip():
                        continue
                    if match or ref:
                        tail = text[(ref or match).end():]
                        nums = re.findall(NUMBER,tail)
                        if len(nums)>1:
                            warnings.add('Colonnes à départager · '+ACCOUNTS[codes])
                        elif nums:
                            put(codes,nums[0],not ref)
                        break
                continue

            supplier = SUPPLIER.search(text)
            if supplier:
                put('fournisseur',raw[supplier.start():supplier.end()])
            for key,pattern in LABELS.items():
                m = re.search(r'^(?:(?:numero|n[°o])\s*)?(?:'+pattern+r')\s*(?:numero|n[°o]|#|[:;\t])\s*[:;]?\s*(.+)',text)
                if not m and key in ('client','contrat','numero'):
                    m = re.search(r'^(?:numero|n[°o])\s*(?:de )?(?:'+pattern+r')\s+(.+)',text)
                if m:
                    value = raw[m.start(1):]
                    put(key,value.split()[0] if key in ('client','contrat','numero') else value)
            for key,pattern in [('siret','siret'),('pdl','pdl|prm|point de livraison')]:
                m = re.search(r'\b(?:'+pattern+r')\b\D{0,12}((?:\d\s*){14})(?!\d)',text)
                if m:
                    put(key,m[1])
            for key,pattern in [('avoir',r'\bavoir\b'),('regularisation','regularisation'),
                                ('exoneration','exoner'),('reduction','tarif reduit|taux reduit')]:
                if re.search(pattern,text):
                    put(key,raw,True)
            total = re.search(r'total\s+(ht|ttc)\b\D{0,6}?('+NUMBER+')',text)
            if total:
                put(total[1],total[2])
            tax = TAX.search(text)
            if OTHER.search(text):
                if tax or 'gaz' in text:
                    warnings.add('Énergie ou taxes mélangées · isoler la part électrique')
                continue
            quantities = QUANTITY.findall(text)
            if tax or 'assiette' in text and 'accise' in text:
                if tax:
                    put('libelle',raw[tax.start():tax.end()])
                if quantities:
                    qty,unit = quantities[0]
                    put('base',format(amount(qty)/(1000 if unit=='kwh' else 1),'f'))
                rate = re.search('('+NUMBER+r')\s*(?:€|eur)\s*/\s*([mk]wh)',text)
                if rate:
                    put('taux',str(amount(rate[1])*(1000 if rate[2]=='kwh' else 1)))
                amounts = re.findall('('+NUMBER+r')\s*(?:€|eur)(?!\s*/)',text)
                if not amounts and tax and not quantities and not rate:
                    amounts = re.findall(NUMBER,text[tax.end():])
                if amounts:
                    put('taxe',amounts[-1],len(amounts)>1)
            elif quantities and re.search(r'consommation|energie active|volume facture',text):
                for qty,unit in quantities:
                    key = 'estime' if 'estim' in text else 'reel'
                    strong = re.search(r'reelle|releve|mesuree|estim',text)
                    if not strong:
                        warnings.add('Nature de la consommation à préciser · réelle ou estimée')
                        key = 'estime'
                    put(key,str(amount(qty)*(1000 if unit=='mwh' else 1)),not strong)
    return found, sorted(warnings)
