"""Regression tests for the shared revenue/commission workflow."""
import os
import unittest
from datetime import date
from decimal import Decimal
from unittest.mock import MagicMock, patch

os.environ['LOCAL_MODE'] = '1'
import app as crm
from commissions import commission_summary, finance_period


class FinanceWorkflowTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(crm, 'session_user_is_active', return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = crm.app.test_client()
        with self.client.session_transaction() as session:
            session['user'] = dict(id=1, username='Alice', role='admin')
            session['csrf_token'] = 'test'

    def test_period_validation_before_database_access(self):
        with patch.object(crm, 'get_db') as db:
            for endpoint in ['/chiffre-affaire', '/commissions', '/commissions/export.pdf']:
                for query in ['year=0', 'year=10000', 'year=x', 'month=x', 'month=0', 'month=13']:
                    with self.subTest(endpoint=endpoint, query=query):
                        self.assertEqual(self.client.get(endpoint + '?' + query).status_code, 400)
            db.assert_not_called()
        self.assertEqual(finance_period({'month': ''}, 2026, 12), (2026, None))

    def test_string_dates_and_cent_conservation(self):
        rows = [dict(date='2026-12-04', commercial='Alice', montant='0.05', commission_rate=50, aleo_rate=50)]
        summary = commission_summary(rows)
        self.assertEqual(rows[0]['date'], date(2026, 12, 4))
        self.assertEqual(summary['total']['ca'], sum(summary['total'][k] for k in ('commercial', 'admin', 'aleo')))

    def test_missing_rate_completion_is_explicit_and_preserves_filters(self):
        conn = MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        with patch.object(crm, 'get_db', return_value=conn), patch.object(crm, 'ensure_commissions_schema'):
            response = self.client.post('/revenus/8/commission', data=dict(
                csrf_token='test', commission_rate='25,50', year=2025, month=11, commercial='Bob'))
        self.assertEqual(response.status_code, 302)
        self.assertIn('year=2025&month=11&commercial=Bob', response.location)
        query, params = cur.execute.call_args.args
        self.assertEqual(params, (Decimal('25.50'), Decimal('74.50'), 8))
        self.assertIn('commission_rate IS NULL OR aleo_rate IS NULL', query)
        self.assertIn("COALESCE(payment_status, 'to_invoice')='to_invoice'", query)
        conn.commit.assert_called_once()

    def test_missing_rate_completion_rejects_bad_rate_csrf_and_commercial(self):
        with patch.object(crm, 'get_db') as db:
            self.assertEqual(self.client.post('/revenus/8/commission').status_code, 403)
            self.client.post('/revenus/8/commission', data=dict(csrf_token='test', commission_rate='NaN'))
            with self.client.session_transaction() as session:
                session['user']['role'] = 'commercial'
            self.client.post('/revenus/8/commission', data=dict(csrf_token='test', commission_rate=25))
            db.assert_not_called()

    def test_annual_ca_and_monthly_commissions_match(self):
        rows = [dict(id=1, date=date(2026, 12, 4), commercial='Alice', montant=650,
                     commission_rate=30, aleo_rate=70, client_id=None, client_name='Test')]
        conn = MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        with patch.object(crm, 'get_db', return_value=conn), patch.object(crm, 'ensure_commissions_schema'), \
             patch.object(crm, 'render_template', return_value='ok') as render:
            cur.fetchall.side_effect = [rows, [], [dict(name='Alice')]]
            self.assertEqual(self.client.get('/chiffre-affaire?year=2026&month=').status_code, 200)
            ca = render.call_args.kwargs
            self.assertIsNone(ca['selected_month'])
            cur.fetchall.side_effect = [rows, [dict(name='Alice')]]
            self.assertEqual(self.client.get('/commissions?year=2026&month=12').status_code, 200)
            commissions = render.call_args.kwargs
            self.assertEqual(ca['monthly_total'], commissions['summary']['total'])
            self.assertEqual(ca['monthly_total']['aleo'], Decimal('390'))
        with crm.app.test_request_context('/'):
            context = dict(current_user=dict(id=1, role='admin', username='Alice'), available_endpoints=[], csrf_token='test', format_date=str)
            html = crm.app.jinja_env.get_template('chiffre_affaire.html').render(**ca, **context)
            self.assertIn('Total annuel', html)
            self.assertIn('390.00 EUR', html)
            html = crm.app.jinja_env.get_template('commissions.html').render(**commissions, **context)
            self.assertIn('month=12', html)
            self.assertIn('390.00', html)


if __name__ == '__main__':
    unittest.main()
