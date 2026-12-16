"""Phase 1: administrative facts only. No inference of eligibility or legal deadlines."""
from datetime import date
from decimal import Decimal, InvalidOperation
import re

STATUSES = dict(nouveau='Nouveau dossier', attente='En attente de documents',
                recu='Documents reçus', incomplet='Dossier incomplet',
                analyse='Analyse en cours', clos='Dossier clôturé')
PROFILE = dict(nom_commercial='Nom commercial', naf='Code NAF / APE', forme='Forme juridique',
               siege='Adresse du siège', secondaires='Activités secondaires',
               industrie='Description de l’activité industrielle', representant='Représentant légal',
               contact='Contact', telephone='Téléphone', email='Adresse électronique',
               comptable='Coordonnées de l’expert-comptable', observations='Observations internes')
# Fixed allowlists shared by forms, validation and persistence.
SECTIONS = {
    'etablissements': ('Établissement', dict(siret='SIRET', nom='Nom du site', adresse='Adresse', activite='Activité')),
    'compteurs': ('Compteur', dict(etablissement_id='Établissement', reference='PDL / PRM', adresse='Adresse',
                                  segment='Segment', puissance='Puissance et unité', activite='Usage alimenté',
                                  debut='Mise en service', fin='Fermeture', mwh='Consommation annuelle (MWh)',
                                  pieces='Pièces du compteur')),
    'contrats': ('Fourniture', dict(compteur_id='Compteur', fournisseur='Fournisseur', titulaire='Titulaire',
                                   debut='Début du contrat', fin='Fin du contrat')),
    'exercices': ('Exercice fiscal', dict(debut='Ouverture', fin='Clôture')),
}
PIECES = ('à vérifier', 'incomplètes', 'reçues')


def text(value, required=False):
    value = (value or '').strip()
    if required and not value:
        raise ValueError('Complétez les champs obligatoires.')
    if len(value) > 5000 or '\x00' in value:
        raise ValueError('Champ invalide ou trop long (5 000 caractères maximum).')
    return value


def number(value):
    if not re.fullmatch(r'[1-9][0-9]{0,17}', str(value)):
        raise ValueError('Identifiant invalide.')
    return int(value)


def identifier(value, size):
    digits = re.sub(r'[\s.-]', '', value or '')
    if not re.fullmatch(r'[0-9]{%d}' % size, digits):
        raise ValueError(f'Identifiant attendu sur {size} chiffres.')
    return digits


def day(value, required=False):
    if not value and not required:
        return None
    try:
        return date.fromisoformat(value or '')
    except ValueError:
        raise ValueError('Date absente ou invalide.') from None


def consumption(value):
    if not value:
        return None
    try:
        amount = Decimal(value.replace(',', '.').replace(' ', ''))
    except InvalidOperation:
        raise ValueError('Consommation invalide.') from None
    if not amount.is_finite() or not 0 <= amount < 10**12 or amount.as_tuple().exponent < -6:
        raise ValueError('Indiquez les MWh positifs avec six décimales au maximum.')
    return amount


def case_values(form):
    status = form.get('statut', 'nouveau')
    if status not in STATUSES:
        raise ValueError('Statut inconnu.')
    deadline = day(form.get('limite'))
    source = text(form.get('source_limite'))
    if deadline and not source:
        raise ValueError('Précisez la source de l’échéance manuelle.')
    return dict(entreprise=text(form.get('entreprise'), True),
                siren=identifier(form['siren'], 9) if form.get('siren') else None,
                secteur=text(form.get('secteur')), statut=status,
                ouverture=day(form.get('ouverture'), True), limite=deadline, source_limite=source,
                profil={key: text(form.get(key)) for key in PROFILE})


def section_values(section, form):
    values = {key: text(form.get(key)) for key in SECTIONS[section][1]}
    for key in ('debut', 'fin'):
        if key in values:
            values[key] = day(values[key], section == 'exercices' or (section == 'contrats' and key == 'debut'))
    if values.get('debut') and values['fin'] and values['fin'] < values['debut']:
        raise ValueError('La date de fin doit suivre la date de début.')
    if section == 'etablissements':
        values['siret'] = identifier(values['siret'], 14)
        text(values['nom'], True)
        text(values['adresse'], True)
    elif section == 'compteurs':
        values['etablissement_id'] = number(values['etablissement_id'])
        values['reference'] = ''.join(text(values['reference'], True).upper().split())
        values['mwh'] = consumption(values['mwh'])
        if values['pieces'] not in PIECES:
            raise ValueError('Statut documentaire inconnu.')
    elif section == 'contrats':
        values['compteur_id'] = number(values['compteur_id'])
        text(values['titulaire'], True)
        text(values['fournisseur'], True)
    return values


def urgency(deadline, today):
    if not deadline:
        return None
    days = (deadline - today).days
    if days < 0:
        return 'Échéance passée à vérifier'
    for threshold in (7, 15, 30, 60, 90):
        if days <= threshold:
            return f'J-{days} · alerte {threshold} j'
    return None
