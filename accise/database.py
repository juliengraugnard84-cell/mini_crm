"""All writes run under the parent lock and share the audit transaction."""
import json
from psycopg2.extras import Json
from flask import abort
from .domain import SECTIONS, number, text, identifier


def encoded(value):
    return Json(value, dumps=lambda item: json.dumps(item, default=str, ensure_ascii=False))


def one(cur, query, params):
    cur.execute(query, params)
    row = cur.fetchone()
    if not row:
        abort(404)
    return dict(row)


def get_case(cur, case_id, form=None):
    row = one(cur, 'SELECT * FROM accise_dossiers WHERE id=%s' +
              (' FOR UPDATE' if form is not None else ''), (case_id,))
    if form is not None and number(form.get('revision')) != row['revision']:
        raise ValueError('Ce dossier a changé. Rechargez la fiche avant de recommencer.')
    return row


def audit(cur, case_id, actor, action, before, after, reason):
    cur.execute('''INSERT INTO accise_historique(dossier_id,auteur,operation,avant,apres,motif)
                   VALUES(%s,%s,%s,%s,%s,%s)''',
                (case_id, actor, action, encoded(before) if before else None, encoded(after), reason))
    cur.execute('UPDATE accise_dossiers SET revision=revision+1 WHERE id=%s', (case_id,))


def crm_client(cur, key):
    return one(cur, '''SELECT id,name,siret,address,phone,email,gerant_nom FROM crm_clients WHERE id=%s''',
               (number(key),))


def link(cur, case, client_id):
    client = crm_client(cur, client_id)
    if client['siret']:
        digits = ''.join(c for c in client['siret'] if c.isdigit())
        if len(digits) in (9,14) and digits[:9] != case['siren']:
            raise ValueError('Le SIREN doit correspondre aux neuf premiers chiffres de la fiche CRM.')
    cur.execute('INSERT INTO accise_clients(dossier_id,client_id) VALUES(%s,%s)', (case['id'],client['id']))
    return client['id']


def find_duplicates(cur, data, client_id):
    # Serialize concurrent creations, including requests from two browser tabs.
    cur.execute("SELECT pg_advisory_xact_lock(hashtext('accise.creation'))")
    cur.execute('''SELECT id FROM accise_dossiers d WHERE siren=%s
                   OR lower(entreprise)=lower(%s)
                   OR EXISTS (SELECT 1 FROM accise_clients WHERE dossier_id=d.id AND client_id=%s)
                   ORDER BY id DESC LIMIT 1''', (data['siren'], data['entreprise'], client_id))
    return cur.fetchone()


def save_case(cur, actor, form, data, case_id):
    params = (data['entreprise'], data['siren'], data['secteur'], data['ouverture'], data['statut'],
              data['limite'], data['source_limite'], encoded(data['profil']))
    if case_id:
        old = get_case(cur, case_id, form)
        if old['siren'] != data['siren']:
            cur.execute('''SELECT 1 FROM accise_etablissements WHERE dossier_id=%s
                           UNION ALL SELECT 1 FROM accise_clients a JOIN crm_clients c ON a.client_id=c.id
                           WHERE dossier_id=%s AND length(regexp_replace(c.siret,'[^0-9]','','g')) IN (9,14)
                           AND left(regexp_replace(c.siret,'[^0-9]','','g'),9) IS DISTINCT FROM %s''',
                        (case_id,case_id,data['siren']))
            if cur.fetchone():
                raise ValueError('SIREN verrouillé par les rattachements existants.')
        reason = text(form.get('motif'), True)
        cur.execute('''UPDATE accise_dossiers SET entreprise=%s,siren=%s,secteur=%s,ouverture=%s,
                       statut=%s,limite=%s,source_limite=%s,profil=%s WHERE id=%s''', params+(case_id,))
        audit(cur, case_id, actor, 'Modification du dossier', old, data, reason)
        return case_id

    client_id = number(form['client_id']) if form.get('client_id') else None
    siret = identifier(form['siret'], 14) if form.get('siret') else None
    if siret and siret[:9] != data['siren']:
        raise ValueError('Le SIREN doit correspondre aux neuf premiers chiffres du SIRET.')
    duplicate = find_duplicates(cur, data, client_id)
    reason = text(form.get('motif'))
    if duplicate and not (form.get('distinct') == 'oui' and reason):
        raise ValueError(f'Un dossier similaire existe déjà (n° {duplicate[0]}). Vérifiez-le ou justifiez un dossier distinct.')
    case = one(cur, '''INSERT INTO accise_dossiers(entreprise,siren,secteur,ouverture,statut,limite,
                    source_limite,profil,cree_par) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *''',
               params+(actor,))
    case_id = case['id']
    if client_id:
        case['client_id'] = link(cur,case,client_id)
    if siret:
        case['site'] = one(cur, '''INSERT INTO accise_etablissements(dossier_id,siret,nom,adresse)
                           VALUES(%s,%s,%s,%s) RETURNING *''',
                           (case_id,siret,data['entreprise'],data['profil']['siege']))
    audit(cur, case_id, actor, 'Création du dossier', None, case, reason or 'Ouverture par l’administrateur')
    return case_id


def save_section(cur, case_id, actor, section, form, values):
    case = get_case(cur, case_id, form)
    key = number(form['id']) if form.get('id') else None
    # SQL identifiers come exclusively from SECTIONS, never from submitted fields.
    table = 'accise_' + section
    columns = list(SECTIONS[section][1])
    old = one(cur, f'SELECT * FROM {table} WHERE dossier_id=%s AND id=%s', (case_id,key)) if key else None
    reason = text(form.get('motif'), bool(old)) or 'Ajout par l’administrateur'
    if section == 'etablissements':
        if not case['siren'] or values['siret'][:9] != case['siren']:
            raise ValueError('Renseignez le SIREN correspondant dans la fiche entreprise.')
    if section == 'compteurs':
        site = one(cur, 'SELECT adresse FROM accise_etablissements WHERE dossier_id=%s AND id=%s',
                   (case_id,values['etablissement_id']))
        values['adresse'] = values['adresse'] or site['adresse']
        if key:
            cur.execute('''SELECT 1 FROM accise_contrats WHERE compteur_id=%s
                           AND (debut < %s OR COALESCE(fin,'infinity'::date) > %s)''',
                        (key,values['debut'],values['fin']))
            if cur.fetchone():
                raise ValueError('Vérifiez les dates des contrats de ce compteur.')
    if section in ('exercices','contrats'):
        query = f"""SELECT 1 FROM {table} WHERE dossier_id=%s AND id<>%s
                    AND daterange(debut,fin,'[]') && daterange(%s,%s,'[]')"""
        params = [case_id, key or 0, values['debut'], values['fin']]
        if section == 'contrats':
            meter = one(cur,'SELECT * FROM accise_compteurs WHERE dossier_id=%s AND id=%s',
                        (case_id,values['compteur_id']))
            if ((meter['debut'] and values['debut'] < meter['debut']) or
                    (meter['fin'] and (not values['fin'] or values['fin'] > meter['fin']))):
                raise ValueError('Le contrat dépasse la période de service du compteur.')
            query += ' AND compteur_id=%s'
            params.append(meter['id'])
        cur.execute(query, params)
        if cur.fetchone():
            raise ValueError('Deux périodes se chevauchent. Les dates de fin sont incluses.')
    params = [values[column] for column in columns]
    if old:
        assignments = ','.join(column+'=%s' for column in columns)
        query = f'UPDATE {table} SET {assignments} WHERE dossier_id=%s AND id=%s RETURNING *'
        params.extend([case_id,key])
    else:
        placeholders = ','.join(['%s'] * len(columns))
        query = f"INSERT INTO {table} ({','.join(columns)},dossier_id) VALUES({placeholders},%s) RETURNING *"
        params.append(case_id)
    result = one(cur, query, params)
    audit(cur,case_id,actor,('Correction · ' if old else 'Ajout · ')+SECTIONS[section][0],old,result,reason)
