import os
import unittest
from datetime import date
from decimal import Decimal
from unittest.mock import MagicMock, patch

os.environ['LOCAL_MODE'] = '1'
import app as crm


class ClientValidationTests(unittest.TestCase):
    def setUp(self):
        active_session = patch.object(crm, 'session_user_is_active', return_value=True)
        active_session.start()
        self.addCleanup(active_session.stop)
        self.conn = MagicMock()
        self.cur = self.conn.cursor.return_value.__enter__.return_value
        self.cur.fetchone.return_value = dict(id=42, name='Dossier test', status='gagne',
                                             owner_id=7, commercial='Alice')
        self.cur.fetchall.return_value = []
        self.client = crm.app.test_client()
        with self.client.session_transaction() as session:
            session['user'] = dict(id=7, username='Alice', role='commercial')
            session['csrf_token'] = 'test'
        for name, kwargs in [('get_db', dict(return_value=self.conn)),
                             ('ensure_commissions_schema', {}),
                             ('can_access_client', dict(return_value=True)),
                             ('render_template', dict(return_value='validation'))]:
            patcher = patch.object(crm, name, **kwargs)
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)

    def post(self, amount='1 250,50', **extra):
        return self.client.post('/clients/42/validation', data=dict(
            csrf_token='test', montant=amount, date='2026-11-19', revenue_source='ade', signed_on='2026-11-17', energy_type='gaz', **extra))

    def inserts(self):
        return [c for c in self.cur.execute.call_args_list if 'INSERT INTO revenus' in c.args[0]]

    def test_records_ca_with_server_side_owner_and_dossier(self):
        response = self.post(commercial='Someone else', client_id=99)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/chiffre-affaire?year=2026', response.location)
        self.assertEqual(self.inserts()[0].args[1],
                         (date(2026, 11, 19), 'Alice', 'Dossier test', 42, Decimal('812.82'), 'ade', 'ade', Decimal('1250.50'), 'ade', Decimal('35'), None, date(2026, 11, 17), 'gaz', 'Alice'))
        self.conn.commit.assert_called_once()

    def test_old_manual_entry_uses_same_dossier_validation(self):
        response = self.client.post('/revenus/add', data=dict(
            csrf_token='test', client_id=42, commercial='Forged', montant='1230.98',
            date='2026-12-03', revenue_source='ade', signed_on='2026-12-03', energy_type='gaz'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.inserts()[0].args[1][1], 'Alice')
        self.assertEqual(self.inserts()[0].args[1][4], Decimal('800.14'))
        self.cur.fetchall.return_value = [dict(id=1)]
        self.cur.execute.reset_mock()
        self.client.post('/revenus/add', data=dict(csrf_token='test', client_id=42))
        self.assertFalse(self.inserts())

    def test_december_totals_share_history_and_commercial_scope(self):
        for role in ('admin', 'commercial'):
            with self.client.session_transaction() as session:
                session['user'] = dict(session['user'], role=role)
            self.cur.fetchall.side_effect = [[dict(
                id=1, date=date(2026, 12, 3), montant=Decimal('1230.98'),
                commercial='Alice', commission_rate=None, aleo_rate=None)], []] + ([[]] if role == 'admin' else [])
            response = self.client.get('/chiffre-affaire?year=2026&commercial=Bob')
            self.assertEqual(response.status_code, 200)
            context = self.render_template.call_args.kwargs
            self.assertEqual(context['ca_annuel_perso'], Decimal('1230.98'))
            self.assertEqual(context['ca_mensuel_par_commercial']['Alice'][12], 1230.98)
            if context['current_month'] == 12:
                self.assertEqual(context['ca_mensuel_perso'], Decimal('1230.98'))
            queries = [call for call in self.cur.execute.call_args_list if 'FROM revenus r' in call.args[0] and 'LEFT JOIN' in call.args[0]]
            self.assertEqual(queries[-1].args[1], (2026, 'Alice' if role == 'commercial' else 'Bob'))
            with crm.app.test_request_context('/'):
                html = crm.app.jinja_env.get_template('chiffre_affaire.html').render(
                    **context, current_user=dict(id=7, username='Alice', role=role), available_endpoints=[], csrf_token='test', format_date=str)
            self.assertIn('Ouvrir la saisie du CA', html)
            self.assertNotIn('name="montant"', html)
        self.cur.fetchall.side_effect = None

    def test_month_filter_totals_and_admin_only_aleo(self):
        for role in ('admin', 'commercial'):
            with self.client.session_transaction() as session:
                session['user'] = dict(session['user'], role=role)
            self.cur.fetchall.side_effect = [[dict(
                id=i, date=date(2026, month, 3), montant=Decimal(amount),
                commercial=name, commission_rate=rate, aleo_rate=100-rate if rate is not None else None)
                for i, month, amount, name, rate in [
                    (1, 12, '100', 'Alice', 30), (2, 12, '200', 'Alice', 30),
                    (3, 11, '900', 'Alice', 30), (4, 12, '50', 'Alice', None)]], []] + ([[]] if role == 'admin' else [])
            self.assertEqual(self.client.get('/chiffre-affaire?year=2026&month=12').status_code, 200)
            context = self.render_template.call_args.kwargs
            self.assertEqual(len(context['historique_ca']), 3)
            self.assertEqual(context['monthly_total']['ca'], Decimal('350'))
            self.assertEqual(context['monthly_total']['commercial'], Decimal('90'))
            self.assertEqual(context['monthly_people']['Alice']['pending'], 1)
            self.assertEqual(context['ca_mensuel_perso'], Decimal('350'))
            self.assertEqual(context['ca_annuel_perso'], Decimal('1250'))
            self.assertEqual('aleo' in context['monthly_total'], role == 'admin')
            if role == 'admin':
                self.assertEqual(context['monthly_total']['aleo'], Decimal('180'))
                self.assertEqual(context['monthly_total']['admin'], Decimal('35'))
            else:
                self.assertNotIn('aleo_amount', vars(context['historique_ca'][0]))
            with crm.app.test_request_context('/'):
                html = crm.app.jinja_env.get_template('chiffre_affaire.html').render(
                    **context, current_user=dict(id=7, username='Alice', role=role),
                    available_endpoints=[], csrf_token='test', format_date=str)
            self.assertEqual('Solde Aléo' in html, role == 'admin')
            self.assertIn('Total Alice', html)
            self.assertIn('Total du mois', html)
            self.assertNotIn('900.00 EUR', html)
        self.cur.fetchall.side_effect = None

    def test_admin_all_commercials_including_zero_ca(self):
        with self.client.session_transaction() as session:
            session['user'] = dict(session['user'], role='admin')
        self.cur.fetchall.side_effect = [[dict(
            id=i, date=date(2026, 12, 3), montant=amount, commercial=name,
            commission_rate=30, aleo_rate=70)
            for i, name, amount in [(1, 'Alice', 100), (2, 'Bob', 250)]], [],
            [dict(name=name) for name in ['Alice', 'Bob', 'Charlie']]]
        self.assertEqual(self.client.get('/chiffre-affaire?year=2026&month=12&commercial=').status_code, 200)
        context = self.render_template.call_args.kwargs
        self.assertEqual(context['monthly_total']['ca'], 350)
        self.assertEqual(context['monthly_people']['Alice']['ca'], 100)
        self.assertEqual(context['monthly_people']['Bob']['ca'], 250)
        self.assertEqual(context['monthly_people']['Charlie']['ca'], 0)
        query = self.cur.execute.call_args_list[0]
        self.assertEqual(query.args[1], (2026,))
        with crm.app.test_request_context('/'):
            html = crm.app.jinja_env.get_template('chiffre_affaire.html').render(
                **context, current_user=dict(id=7, username='Admin', role='admin'),
                available_endpoints=[], csrf_token='test', format_date=str)
        self.assertIn('Tous les commerciaux', html)
        self.assertIn('Total Charlie', html)
        self.cur.fetchall.side_effect = None

    def test_empty_month_and_invalid_month(self):
        self.cur.fetchall.return_value = []
        self.assertEqual(self.client.get('/chiffre-affaire?month=2').status_code, 200)
        context = self.render_template.call_args.kwargs
        self.assertEqual(context['historique_ca'], [])
        self.assertEqual(context['monthly_total']['ca'], 0)
        for month in ('0', '13'):
            self.assertEqual(self.client.get('/chiffre-affaire?month=' + month).status_code, 400)

    def test_existing_ca_prevents_duplicate_submission(self):
        self.cur.fetchall.return_value = [dict(id=1, montant=100, date=date.today())]
        self.assertEqual(self.post().status_code, 302)
        self.assertFalse(self.inserts())

    def test_rejects_invalid_amounts(self):
        for amount in ['', '0', '-1', 'NaN', 'Infinity', '12.345', '1e9999999', 'abc']:
            with self.subTest(amount=amount):
                self.assertEqual(self.post(amount).status_code, 400)
                self.assertFalse(self.inserts())

    def test_invalid_date_preserves_input(self):
        response = self.client.post('/clients/42/validation', data=dict(
            csrf_token='test', montant='25,50', date='2026-02-30'))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.render_template.call_args.kwargs['amount_text'], '25,50')
        self.assertFalse(self.inserts())

    def test_access_and_csrf(self):
        self.can_access_client.return_value = False
        self.assertEqual(self.post().status_code, 403)
        self.can_access_client.return_value = True
        self.assertEqual(self.client.post('/clients/42/validation').status_code, 403)
        self.cur.fetchone.return_value['owner_id'] = 99
        self.assertEqual(self.post().status_code, 403)
        self.assertFalse(self.inserts())

    def test_only_won_dossiers_can_be_validated(self):
        self.cur.fetchone.return_value['status'] = 'en_cours'
        self.assertEqual(self.post().location, '/clients/42')
        self.assertFalse(self.inserts())

    def test_database_failure_allows_retry(self):
        self.conn.commit.side_effect = RuntimeError('database unavailable')
        self.assertEqual(self.post().status_code, 400)
        self.conn.rollback.assert_called()

    def test_status_change_opens_validation(self):
        self.cur.fetchone.return_value['siret'] = None
        with patch.object(crm, 'record_dossier_duplicates', return_value=None), \
             patch.object(crm, 'ensure_client_groups_schema'), \
             patch.object(crm, 'attach_client_group'):
            response = self.client.post('/clients/42/status', data=dict(csrf_token='test', status='gagne'))
        self.assertEqual(response.location, '/clients/42/validation')

    def test_template_renders_form_and_existing_revenue(self):
        with crm.app.test_request_context('/'):
            template = crm.app.jinja_env.get_template('client_validation.html')
            context = dict(client=self.cur.fetchone.return_value, revenues=[], error=None,
                           amount_text='', revenue_date='2026-11-19', csrf_token='test',
                           current_user=None, available_endpoints=[])
            self.assertIn('Valider et intégrer au CA', template.render(**context))
            context['revenues'] = [dict(date=date(2026, 11, 19), montant=1250.5)]
            html = template.render(**context)
            self.assertIn('1250.50', html)
            self.assertNotIn('name="montant"', html)


if __name__ == '__main__':
    unittest.main()
