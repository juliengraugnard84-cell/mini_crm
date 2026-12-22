"""Administrative follow-up is versioned independently of the tax evidence."""
from collections import defaultdict
from datetime import date
from decimal import Decimal as D, ROUND_HALF_UP
import hashlib
import re
from io import BytesIO

from flask import abort, redirect, render_template, request, send_file, session, url_for

from . import database as db, forms, fiscal, reports, tax
from .assistant import snapshot
from .domain import day, number, text, STATUSES

STAGES = [*list(STATUSES.values())[:-1], 'Analyse terminée', fiscal.POSSIBLE, fiscal.YES,
          fiscal.NO, 'En attente de validation', 'En attente de signature', 'Dossier prêt à transmettre',
          'Dossier transmis', 'Demande de complément', 'En attente de remboursement',
          'Remboursement partiel', 'Remboursement obtenu', 'Demande rejetée', 'Dossier clôturé']
MODES = dict(percent='Pourcentage du remboursement obtenu', fixed='Forfait fixe',
             both='Forfait et pourcentage', free='Étude gratuite',
             future='Pourcentage des économies réalisées', other='Autre montant contractuel')
STEPS = ['À étudier', 'Signature', 'Envoi fournisseur', 'Réception confirmée', 'Tarif appliqué',
         'Première facture vérifiée', 'Révision annuelle', 'Correction']
ZERO = D(0)


def amount(value, places=2, maximum=99999999999):
    raw = (value or '').strip().replace(',', '.')
    if not re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,%d})?' % places, raw) or D(raw) > maximum:
        raise ValueError('Montant ou taux manquant, hors limites ou trop précis.')
    return D(raw)


def money(n):
    return n.quantize(D('0.01'), rounding=ROUND_HALF_UP)


def choose(key, choices):
    if key not in choices:
        raise ValueError('Choix invalide.')
    return key


def history(cur, case_id):
    cur.execute('SELECT * FROM accise_operations WHERE dossier_id=%s ORDER BY id', (case_id,))
    return [dict(r) for r in cur.fetchall()]


def accounts(cur, keys, events):
    cur.execute("""SELECT dossier_id,sum(CASE WHEN statut='termine' THEN coalesce(cout,maximum) ELSE maximum END)
                   FROM accise_couts_api WHERE dossier_id=ANY(%s) AND statut<>'refuse' GROUP BY dossier_id""",(keys,))
    costs = dict(cur.fetchall())
    cur.execute("""SELECT to_regclass('finance_invoices'),to_regclass('finance_payments'),
                   to_regclass('finance_invoice_lines'),to_regclass('finance_profiles'),to_regclass('finance_settings')""")
    ready = all(cur.fetchone())
    invoices = defaultdict(list)
    owners = {e['details']['id']:k for k in keys for e in events[k] if e['nature']=='facture'}
    if owners and ready:
        ids = list(owners)
        cur.execute("""SELECT i.id,i.original_id,i.status,i.number,i.total,i.net,i.due_on,
            coalesce((SELECT sum(amount) FROM finance_payments WHERE invoice_id=i.id),0) paid
            FROM finance_invoices i WHERE (i.id=ANY(%s) OR i.original_id=ANY(%s))
            AND i.issuer->>'accise_private'='true' ORDER BY i.id""", (ids, ids))
        for r in cur.fetchall():
            invoices[owners[r['original_id'] or r['id']]].append(dict(r))
    return {k:dict(usd=costs.get(k,ZERO),ready=ready,invoices=invoices[k]) for k in keys}


def totals(account, studies, events):
    state = dict(requested=ZERO, received=ZERO, refunds={}, plans={}, letters={}, invoices=[],
                 billed=ZERO, paid=ZERO, outstanding=ZERO, reserved=ZERO, contract={}, follow={})
    ids = []
    for event in events:
        k, v = event['nature'], event['details']
        if k == 'suivi':
            state['follow'] = v
            state['requested'] = D(v['demande'])
        elif k == 'remboursement':
            state['refunds'][v['reference']] = v
        elif k == 'contrat':
            state['contract'] = v
        elif k == 'projection':
            state['plans'][v['compteur'], v['annee']] = v
        elif k == 'courrier':
            state['letters'][v['type']] = v['corps']
        elif k == 'facture':
            ids.append(v['id'])
    state['received'] = sum((D(v['montant']) for v in state['refunds'].values()), ZERO)
    eligible = [s for s in studies if s['usable']]
    state['potential'] = sum((D(s['resultat']['potentiel']) for s in eligible), ZERO) if eligible else None
    state['savings'] = {}
    for p in state['plans'].values():
        for key in [(p['annee'], p['site']), (p['annee'], 'Total annuel')]:
            state['savings'][key] = state['savings'].get(key, ZERO) + D(p['gain'])
    state.update(account)
    if ids and state['ready']:
        if not set(ids).issubset({i['id'] for i in state['invoices']}):
            raise ValueError('Rapprochement des factures nécessaire.')
        for i in state['invoices']:
            if i['status'] == 'issued':
                state['billed'] += i['net']
                state['paid'] += i['paid']
                state['outstanding'] += i['total'] - i['paid']
            elif i['status'] == 'draft':
                state['reserved'] += max(ZERO, i['net'])
    c = state['contract']
    if c and (not ids or state['ready']):
        fixed, rate = D(c['fixe']), D(c['taux']) / 100
        base = state['received']
        potential = state['potential']
        if c['mode'] == 'future':
            base = D(c['realise'])
            potential = sum((D(p['gain']) for p in state['plans'].values()), ZERO) or None
        net = money(fixed + rate * base)
        vat = money(net * D(c['tva']) / 100)
        state.update(net=net, vat=vat, gross=net+vat, balance=net-state['billed']-state['reserved'],
                     estimate=None if potential is None and rate else money(fixed+rate*(potential or ZERO)),
                     margin=None if state['usd'] and not c['change'] else
                     money(net-D(c['couts'])-state['usd']*D(c['change'] or 0)))
    return state


def draft(cur, actor, case, state, form):
    due = day(form.get('echeance'), True)
    net = state.get('balance')
    if not state['ready'] or not net or net < 0 or due < date.today() or net >= 10**13:
        raise ValueError('Solde ou échéance incompatible avec la facturation.')
    cur.execute('SELECT details FROM finance_profiles WHERE user_id=%s FOR UPDATE', (actor,))
    profile = cur.fetchone()
    issuer = profile[0] if profile else {}
    recipient = dict(company=case['entreprise'], address=case['profil'].get('siege'), siren=case['siren'])
    rate = D(state['contract']['tva'])
    if (not all(issuer.get(k) for k in ('company','address','siret','vat_regime','legal_notes'))
            or not recipient['address'] or amount(str(issuer.get('vat_rate',''))) != rate):
        raise ValueError('Vérifiez le profil de facturation, son taux de TVA et le siège du client.')
    tax = money(net*rate/100)
    cur.execute("SELECT set_config('crm.actor',%s,true)", (str(actor),))
    cur.execute("""INSERT INTO finance_invoices(user_id,kind,issued_on,due_on,period,issuer,recipient,
                vat_rate,net,tax,total) VALUES(%s,'standard',%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                (actor,date.today(),due,date.today().strftime('%Y-%m'),db.encoded(dict(issuer,accise_private=True)),
                 db.encoded(recipient),rate,net,tax,net+tax))
    iid = cur.fetchone()[0]
    cur.execute("""INSERT INTO finance_invoice_lines(invoice_id,label,category,amount,snapshot)
                  VALUES(%s,%s,'honoraires',%s,'{}')""", (iid,text(form.get('libelle'),True),net))
    return dict(id=iid, ht=net, revision=case['revision'])


def verify_draft(cur, invoice_id):
    """Recheck the basis under the same case lock as follow-up writes."""
    cur.execute("""SELECT d.revision,o.details,o.id,o.dossier_id FROM accise_operations o
                   JOIN accise_dossiers d ON d.id=o.dossier_id
                   WHERE o.nature='facture' AND o.details->>'id'=%s FOR UPDATE OF d""",(str(invoice_id),))
    origin = cur.fetchone()
    if not origin or origin['revision'] != origin['details']['revision']:
        raise ValueError('Fiche modifiée. Annulez puis recréez le brouillon après contrôle.')
    cur.execute("""SELECT 1 FROM accise_operations WHERE dossier_id=%s AND id>%s
                   AND nature IN ('contrat','remboursement')""",(origin['dossier_id'],origin['id']))
    if cur.fetchone():
        raise ValueError('Base modifiée. Annulez puis recréez le brouillon après contrôle.')


def record(cur, case, data, actor, f):
    state = data['state']
    kind = f.get('action')
    reason = text(f.get('motif'), True)
    when = day(f.get('date'), True)
    if when > date.today():
        raise ValueError('Une opération réalisée ne peut pas être datée dans le futur.')
    if kind == 'suivi':
        stage = choose(f.get('etape'), STAGES)
        if stage in (fiscal.YES, fiscal.NO, fiscal.POSSIBLE) and not any(
                s['resultat']['statut'] == stage and (s['usable'] if stage == fiscal.YES
                else s['empreinte'] == data['stamp']) for s in data['studies']):
            raise ValueError('Cette conclusion nécessite une étude à jour.')
        sent = stage == 'Dossier transmis'
        proof = f.get('preuve')
        if proof and number(proof) not in [d['id'] for d in data['docs']]:
            abort(404)
        if stage == 'Demande rejetée' and not text(f.get('rejet')):
            raise ValueError('Précisez le motif de rejet.')
        if sent and not proof and f.get('atteste') != 'oui':
            raise ValueError('Joignez une preuve ou confirmez personnellement le dépôt.')
        v = dict(etape=stage, demande=amount(f.get('demande')), reference=text(f.get('reference'),sent),
                 preuve=proof, confirmation=sent and not proof, relance=day(f.get('relance')),
                 rejet=text(f.get('rejet')) if stage=='Demande rejetée' else None,
                 canal=choose(f.get('canal'), ['Interne','Client','Administration','Fournisseur']))
    elif kind == 'remboursement':
        ref = text(f.get('reference'), True)
        if (ref in state['refunds']) != (f.get('corriger') == 'oui'):
            raise ValueError('Vérifiez la référence et confirmez toute correction.')
        value = amount(f.get('montant'))
        if not value and ref not in state['refunds']:
            raise ValueError('Montant nul.')
        v = dict(reference=ref, montant=value)
    elif kind == 'projection':
        m = next((m for m in data['meters'] if m['id'] == number(f.get('compteur'))), None)
        year = number(f.get('annee'))
        if not m or not 1900 <= year <= 9999:
            raise ValueError('Compteur ou année invalide.')
        qty, current, reduced = [amount(f.get(k),6,99999999) for k in ('mwh','actuel','reduit')]
        if reduced > current:
            raise ValueError('Vérifiez les tarifs.')
        v = dict(compteur=m['id'], site=m['site']+' · '+m['siret'], reference=m['reference'],
                 annee=year, mwh=qty, actuel=current, reduit=reduced, gain=money(qty*(current-reduced)),
                 etape=choose(f.get('etape'),STEPS), revue=day(f.get('revue'),True))
    elif kind == 'contrat':
        mode = choose(f.get('mode'), MODES)
        v = dict(mode=mode, fixe=amount(f.get('fixe')) if mode in ('fixed','both','other') else ZERO,
                 taux=amount(f.get('taux'),4,100) if mode in ('percent','both','future') else ZERO,
                 realise=amount(f.get('realise')) if mode=='future' else ZERO,
                 tva=amount(f.get('tva'),2,100), couts=amount(f.get('couts')),
                 change=amount(f['change'],6) if f.get('change') else None)
        if v['fixe'] and f.get('acquis') != 'oui':
            raise ValueError('Confirmez que le montant fixe est acquis.')
        if v['change'] == ZERO:
            raise ValueError('Taux de change nul.')
    elif kind == 'courrier':
        v = dict(type=choose(f.get('type'),reports.LETTERS), corps=text(f.get('corps'),True))
    elif kind == 'facture' and f.get('valider') == 'oui':
        v = draft(cur, actor, case, state, f)
    else:
        abort(400)
    cur.execute("""INSERT INTO accise_operations(dossier_id,auteur,nature,jour,motif,details)
                VALUES(%s,%s,%s,%s,%s,%s)""", (case['id'],actor,kind,when,reason,db.encoded(v)))
    return v


def dashboard(cur, rows, args):
    accepted = []
    field = args.get('indicateur') or 'received'
    choose(field, METRICS)
    low = amount(args['minimum']) if args.get('minimum') else None
    keys = [r['id'] for r in rows]
    events, studies = defaultdict(list), defaultdict(list)
    cur.execute("""SELECT dossier_id,nature,details FROM accise_operations
                   WHERE dossier_id=ANY(%s) AND nature<>'courrier' ORDER BY id""",(keys,))
    for event in cur.fetchall():
        events[event['dossier_id']].append(event)
    balances = accounts(cur,keys,events)
    cur.execute("""SELECT DISTINCT ON (t.dossier_id,t.exercice_id)
                   t.dossier_id,t.empreinte,t.resultat,e.fin
                   FROM accise_etudes t JOIN accise_exercices e
                   ON e.id=t.exercice_id AND e.dossier_id=t.dossier_id
                   WHERE t.dossier_id=ANY(%s) AND NOT t.simulation
                   ORDER BY t.dossier_id,t.exercice_id,t.id DESC""",(keys,))
    for study in cur.fetchall():
        studies[study['dossier_id']].append(dict(study))
    stamps = tax.fingerprints(cur,list(studies)) if studies else {}
    for row in rows:
        key = row['id']
        state = totals(balances[key],forms.assess(studies[key],stamps.get(key)),events[key])
        due = [p['revue'] for p in state['plans'].values()] + [state['follow'].get('relance')]
        row['next_date'] = min((day(d) for d in due if d), default=None)
        row['stage'] = state['follow'].get('etape', STATUSES[row['statut']])
        row['state'] = state
        if args.get('etape') and row['stage'] != args['etape']:
            continue
        if args.get('relances') and (not row['next_date'] or row['next_date'] > date.today()):
            continue
        if low is not None and (state.get(field) is None or state[field] < low):
            continue
        accepted.append(row)
    rows[:] = accepted
    return {k:sum(vals,ZERO) if (vals:=[r['state'][k] for r in rows if r['state'].get(k) is not None])
            else None for k in METRICS}


METRICS = dict(potential='Récupérable estimé', requested='Demandé', received='Obtenu',
               estimate='Honoraires potentiels HT', net='Acquis HT', billed='Facturé HT',
               paid='Encaissé TTC', outstanding='Solde TTC')


def overview(cur,case):
    case_id = case["id"]
    data = snapshot(cur, case)
    events = history(cur, case_id)
    account = accounts(cur,[case_id],{case_id:events})[case_id]
    state = totals(account,data['studies'],events)
    data.update(events=events, state=state)
    version = hashlib.sha256(str((data['version'], [e['id'] for e in events],
                                 state['invoices'], state['usd'])).encode()).hexdigest()
    return data,version


def register_operations(bp, crm, transactional):
    @bp.route('/<int:case_id>/suivi', methods=['GET','POST'])
    @transactional
    def operations(cur, case_id):
        f = request.form if request.method == 'POST' else None
        case = db.get_case(cur, case_id, f)
        data,version = overview(cur,case)
        if f is None:
            return render_template('accise/operations.html', **data, token=version, metrics=METRICS,
                                   stages=STAGES, modes=MODES, steps=STEPS, letters=reports.LETTERS)
        if f.get('version') != version:
            raise ValueError('Le suivi a changé. Rechargez la page.')
        actor = session['user']['id']
        if f.get('action') == 'export':
            if f.get('valider') != 'oui':
                abort(403)
            name, content, manifest = reports.export(cur, crm, data, f)
            cur.execute("""INSERT INTO accise_historique(dossier_id,auteur,operation,apres,motif)
                        VALUES(%s,%s,'Export validé',%s,%s)""", (case_id,actor,db.encoded(dict(
                        fichier=name, version=version, contenu=manifest, sha256=hashlib.sha256(content).hexdigest())),
                        'Sélection et contenu approuvés par l’administrateur'))
            return send_file(BytesIO(content),as_attachment=True,download_name=name), 200
        v = record(cur, case, data, actor, f)
        if f['action']=='facture':
            return redirect(url_for('finance.invoice',invoice_id=v['id']))
        return redirect(url_for('accise.operations',case_id=case_id,_anchor=f['action']))
