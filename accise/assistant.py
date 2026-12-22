"""Local dossier answers. No document text, user question or financial result sent remotely."""
from datetime import date
import hashlib
import re

from . import controls, forms, jobs, tax
from .reconcile import reconcile

QUESTIONS = ['Pourquoi ce dossier est-il incomplet ?', 'Quelles factures manquent ?',
             'Quels compteurs restent à analyser ?', 'Quel régime pourrait s’appliquer ?',
             'Comment la valeur ajoutée a-t-elle été calculée ?', 'Quel montant pourrait être récupéré ?',
             'Quelle est la date limite de réclamation ?', 'Quels formulaires préparer ?',
             'Quels justificatifs demander ?', 'Préparer un courrier', 'Faire une synthèse']


def snapshot(cur,case):
    meters,years=controls.perimeter(cur,case['id'])
    rows=controls.control_rows(cur,case,meters,years)
    report=reconcile(rows,meters,years)
    studies=forms.studies(cur,case['id'])
    stamp=tax.fingerprint(cur,case['id'])
    cur.execute("""SELECT (SELECT max(id) FROM accise_etudes WHERE dossier_id=%s),
        (SELECT max(id) FROM accise_declarations WHERE dossier_id=%s),
        (SELECT max(id) FROM accise_revisions_modeles)""",(case['id'],case['id']))
    version=hashlib.sha256(str((stamp,list(cur.fetchone()),date.today())).encode()).hexdigest()
    cur.execute("""SELECT d.id,d.nom,d.revision,d.categorie,j.statut,jsonb_array_length(x.pages) AS pages
        FROM accise_documents d JOIN accise_jobs j ON j.document_id=d.id
        LEFT JOIN accise_extractions x ON x.document_id=d.id
        WHERE dossier_id=%s AND etat='actif' AND extension<>'zip' ORDER BY d.id""",(case['id'],))
    docs=[dict(r) for r in cur.fetchall()]
    gaps=[f"Compteur {m} · facture à vérifier du {a:%d/%m/%Y} au {b:%d/%m/%Y} inclus"
          for m,a,b in report['gaps']]
    alerts=list(report['alerts'])
    if not docs:
        alerts.append('Aucune pièce importée.')
    for d in docs:
        if d['statut']!='termine':
            alerts.append(f"Pièce {d['id']} · lecture {d['statut']}")
        elif d['categorie']=='inconnu':
            alerts.append(f"Pièce {d['id']} · classement à vérifier")
    pending=[r for r in rows if r['statut'] not in ('valide','ecarte')]
    for r in pending:
        if r['categorie']!='inconnu' and r['traitement']=='termine':
            alerts.append(f"Pièce {r['id']} · ligne {r['ligne']} à contrôler")
    if not case.get('siren'):
        alerts.append('SIREN à compléter.')
    if not case['profil'].get('industrie'):
        alerts.append('Activité réelle et usages de l’électricité à documenter.')
    return dict(case=case,docs=docs,alerts=alerts,gaps=gaps,version=version,studies=studies,
                meters=meters,years=years,rows=rows,stamp=stamp,volumes=report['totals'])


def lines(items,empty=''):
    return '\n'.join('• '+v for v in items) or empty


def missing_items(s):
    gaps=s['gaps']
    alerts=s['alerts']
    missing=['Factures et éventuels avoirs · '+x.replace(' · facture à vérifier','') for x in gaps]
    if not s['meters']:
        missing.append('Liste des points de livraison et adresses de consommation.')
    if not s['years'] or any('liasse' in x for x in alerts):
        missing.append('Dates des exercices et liasses fiscales correspondantes si non transmises.')
    if not s['case']['profil'].get('industrie'):
        missing.append('Description des procédés et des usages de l’électricité.')
    return missing


def letter(missing):
    if not missing:
        return 'Aucune demande précise identifiée. Vérifiez les pièces avant de rédiger un courrier.'
    return ('Projet à relire · aucun envoi\n\nBonjour,\n\nPour poursuivre l’examen de votre dossier, '
            'pourriez-vous nous communiquer les éléments suivants, si vous ne les avez pas déjà transmis ?\n\n'
            +lines(missing)+'\n\nCes éléments permettront de vérifier les périodes concernées. '
            'Le résultat reste soumis à examen.\n\nBien cordialement,\nAleo Conseils')


def answer(cur,s,question):
    q=jobs.plain(question)
    if re.match(r'^(et |pourquoi\b|precise\b|detaille\b|explique\b)',q):
        cur.execute("""SELECT question FROM accise_assistant WHERE dossier_id=%s AND
            empreinte=%s AND operation='local' ORDER BY id DESC LIMIT 1""",(s['case']['id'],s['version']))
        prior=cur.fetchone()
        if prior and not re.search('courrier|lettre|mail',jobs.plain(prior[0])):
            q+=' '+jobs.plain(prior[0])
    sections=[]
    gaps=s['gaps']
    alerts=s['alerts']
    case=s['case']
    studies=s['studies']
    summary=bool(re.search('synthese|resum|bilan|point sur',q))
    if re.search('courrier|lettre|e-?mail|relance',q):
        return letter(missing_items(s))
    if summary:
        sections.append(f"{case['entreprise']} · {len(s['docs'])} pièce(s), {len(s['meters'])} compteur(s), "
                        f"{len(s['years'])} exercice(s).")
    if summary or re.search('factur|compteur|manqu|incomplet|piece|anomal|justific|controle|ecart|pourquoi',q):
        sections.append('Périodes sans facture validée\n'+lines(gaps,
            'Aucune lacune détectée dans les périodes documentées. Vérifier les bornes et les compteurs.'))
        sections.append('Contrôles du dossier\n'+lines(alerts,'Aucune alerte locale. Cela ne vaut pas validation.'))
        if 'justific' in q:
            sections.append('Vérifier également contrats, paiements, avoirs, preuves des usages et remboursements antérieurs.')
    fiscal=summary or re.search(r'eligib|montant|rembours|recuper|regime|calcul|valeur ajoutee|\bva\b|ratio|prescri|date|delai|limite|reclam|echeance|intens|potentiel|pourquoi',q)
    forms_needed=re.search('formulaire|cerfa|teledeclar|declarat',q)
    if fiscal or forms_needed:
        if not studies:
            sections.append('Aucune étude enregistrée hors simulation. Ouvrir Étude fiscale après contrôle des pièces.')
        for study in studies:
            r=study['resultat']
            title=f"Étude {study['id']} · clôture {study['fin']:%d/%m/%Y}"
            if study['empreinte']!=s['stamp'] or any(x['limite'] and not x['expire'] and
                    x['limite']<str(date.today()) for x in r['lignes']):
                sections.append(title+' · périmée. Recalculer avant toute conclusion.')
                continue
            out=[title+' · '+r['statut']+' pour la sélection examinée.']
            if fiscal:
                out.extend(r['alertes'])
                for code,reg in study['sources']['regles'].items():
                    if reg['statut']!='valide':
                        continue
                    d=reg['definition']
                    out.append(f"{code} v{reg['version']} · {d['titre']} · {d['article']}")
                    if re.search('regime|eligib|pourquoi',q):
                        out.append(d['conditions'])
                    if code in r['ratios']:
                        check=r['ratios'][code]
                        out.append(d['formule'])
                        out.append(' · '.join(k+' = '+str(v)+' €' for k,v in study['parametres']['compta'].items()))
                        out.append(f"VA {check['va']} € · "+(check.get('probleme') or
                            f"intensité {check.get('ratio')} % · seuil {d['seuil']} %"))
                if study['usable']:
                    out.append(f"Potentiel hors ZNI {r['potentiel']} € sous réserve de vérification. Aucun remboursement garanti.")
                else:
                    out.append('Aucun montant à retenir automatiquement.')
                for x in r['lignes']:
                    out.append(x['ref']+' · échéance '+(x['limite'] or 'à vérifier')+
                               (' · exclue' if x['expire'] else ''))
            if forms_needed:
                choices=forms.suitable(forms.catalogue(cur),study)
                out.append('Modèles compatibles à examiner, selon les usages et la procédure\n'+
                           lines([m['reference']+' · '+str(m['millesime']) for m in choices.values()
                                  if m['famille']!='VA' or r['ratios']], 'Aucun modèle utilisable pour cette étude.'))
            sections.append('\n'.join(out))
    if re.search('activite|industri|procede|naf',q):
        sections.append('Description déclarée à vérifier\n'+(case['profil'].get('industrie') or 'Non renseignée.')+
                        '\nRapprocher les procédés des usages et des compteurs. Le code NAF seul ne suffit pas.')
    if not sections:
        return 'Je ne peux pas établir ce point à partir des contrôles disponibles. Précisez la question ou choisissez un thème proposé.'
    return '\n\n'.join(sections)
