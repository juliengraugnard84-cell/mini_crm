import os
import unittest
from decimal import Decimal
from datetime import date
from unittest.mock import MagicMock, patch

os.environ['LOCAL_MODE'] = '1'
import app as crm
from commissions import parse_rate, commission_values, revenue_breakdown, commission_summary


class CommissionTests(unittest.TestCase):
    def test_summary_months_people_and_admin_base(self):
        rows = [dict(date=date(2026, month, 1), commercial=name, montant=amount,
                     commission_rate=rate, aleo_rate=100-rate if rate is not None else None)
                for month, name, amount, rate in [(1, 'Alice', 650, 30), (2, 'Alice', 500, 20),
                                                   (1, 'Bob', 100, None)]]
        summary = commission_summary(rows)
        self.assertEqual(summary['total'], dict(ca=Decimal('1250'), commercial=Decimal('295'),
                         admin=Decimal('125'), aleo=Decimal('740'), pending=1, count=3))
        self.assertEqual(summary['months'][1]['admin'], Decimal('75'))
        self.assertEqual(summary['people'][0]['totals']['commercial'], Decimal('295'))
        self.assertEqual(rows[0]['admin_amount'], Decimal('65'))
        self.assertEqual(rows[0]['aleo_balance'], Decimal('390'))
        self.assertIsNone(rows[2]['aleo_balance'])

    def test_personal_sales_never_add_admin_fee(self):
        for name in ('admin',' Julien ', 'JULIEN'):
            row=dict(date=date(2026,12,1),commercial=name,montant='100',commission_rate=95,aleo_rate=5)
            totals=commission_summary([row])['total']
            self.assertEqual((totals['commercial'],totals['aleo'],totals['admin']),(95,5,0))

    def test_admin_rounds_each_revenue_and_empty_summary(self):
        rows = [dict(date=date(2026, 1, 1), commercial='Alice', montant='0.05',
                     commission_rate=50, aleo_rate=50) for _ in range(2)]
        summary = commission_summary(rows)
        self.assertEqual(summary['total']['admin'], Decimal('.02'))
        self.assertEqual(summary['total']['ca'], sum(summary['total'][k] for k in ('commercial', 'admin', 'aleo')))
        self.assertEqual(commission_summary([])['total']['admin'], 0)

    def setUp(self):
        active_session = patch.object(crm, 'session_user_is_active', return_value=True)
        active_session.start()
        self.addCleanup(active_session.stop)

    def test_supplier_edit_requires_admin_and_csrf(self):
        with patch.object(crm, 'get_db') as db:
            response = self.client('commercial').post('/revenus/1/supplier', data=dict(
                csrf_token='test', supplier_name='Fournisseur'))
            self.assertEqual(response.status_code, 302)
            db.assert_not_called()
            self.assertEqual(self.client().post('/revenus/1/supplier').status_code, 403)

    def test_supplier_edit_preserves_ca_and_commission(self):
        conn = MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        with patch.object(crm, 'get_db', return_value=conn), patch.object(crm, 'ensure_commissions_schema'):
            response = self.client().post('/revenus/8/supplier', data=dict(
                csrf_token='test', supplier_name='  Fournisseur choisi  '))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(cur.execute.call_args.args,
                         ('UPDATE revenus SET supplier_name = %s WHERE id = %s RETURNING id', ('Fournisseur choisi', 8)))
        conn.commit.assert_called_once()

    def test_supplier_retention_before_commission(self):
        for source, net, commission, aleo in [('ade', '650', '195', '455'), ('direct', '1000', '300', '700')]:
            initial, retained, actual_net = revenue_breakdown('1 000,00', source)
            self.assertEqual(actual_net, Decimal(net))
            self.assertEqual(initial, retained + actual_net)
            self.assertEqual(commission_values(dict(montant=actual_net, commission_rate=30, aleo_rate=70)),
                             (Decimal(commission), Decimal(aleo)))
        for source in ['', 'other']:
            with self.assertRaises(ValueError):
                revenue_breakdown(1000, source)

    def test_rates(self):
        self.assertEqual(parse_rate('25,50'), Decimal('25.50'))
        for rate in ['-1', '101', 'NaN', 'Infinity', '', '2.345']:
            with self.subTest(rate=rate), self.assertRaises(ValueError):
                parse_rate(rate)

    def test_split_and_cent_rounding(self):
        self.assertEqual(commission_values(dict(montant=1000, commission_rate=30, aleo_rate=70)),
                         (Decimal('300.00'), Decimal('700.00')))
        self.assertEqual(commission_values(dict(montant=.05, commission_rate=50, aleo_rate=50)),
                         (Decimal('.03'), Decimal('.02')))
        self.assertIsNone(commission_values(dict(montant=100, commission_rate=None, aleo_rate=None)))
        self.assertEqual(commission_values(dict(montant=100, commission_rate=0, aleo_rate=100)),
                         (Decimal('0'), Decimal('100')))

    def client(self, role='admin'):
        client = crm.app.test_client()
        with client.session_transaction() as session:
            session['user'] = dict(id=1, username='Alice', role=role)
            session['csrf_token'] = 'test'
        return client

    def test_configuration_is_admin_only_and_csrf_protected(self):
        self.assertEqual(self.client('commercial').get('/admin/commissions').status_code, 302)
        self.assertEqual(self.client().post('/admin/commissions').status_code, 403)
        with patch.object(crm, 'get_db') as db:
            response = self.client('commercial').post('/admin/commissions', data=dict(
                csrf_token='test', commercial_id=1, commission_rate=100, direct_commission_rate=100))
            self.assertEqual(response.status_code, 302)
            db.assert_not_called()

    def test_templates_hide_parameters_from_commercials(self):
        row = dict(id=1, date=date(2026, 11, 19), client_id=None, client_name='Test', commercial='Alice',
                   revenue_source='ade', initial_amount=1000, montant=650, supplier_rate=35,
                   commission_rate=Decimal('27.25'), direct_commission_rate=Decimal('42.75'),
                   commission_amount=Decimal('177.13'), aleo_amount=Decimal('472.87'))
        with crm.app.test_request_context('/'):
            for role in ['admin', 'commercial']:
                context = dict(current_user=dict(id=1, username='Alice', role=role), csrf_token='test', available_endpoints=[],
                               client=row, revenues=[], amount_text='', revenue_date='2026-11-19', error=None)
                html = crm.app.jinja_env.get_template('client_validation.html').render(**context)
                self.assertEqual('data-ade="27.25"' in html, role == 'admin')
                self.assertEqual('data-direct="42.75"' in html, role == 'admin')
                self.assertEqual('retenue de 35 %' in html, role == 'admin')
                self.assertIn('revenue_preview.js', html)
                row['aleo_rate'] = Decimal('72.75')
                context.update(revenues=[row], year=2026, commercial='',
                               summary=commission_summary([row]), pending=0)
                html = crm.app.jinja_env.get_template('commissions.html').render(**context)
                self.assertNotIn('27.25 %', html)
                self.assertNotIn('35 %', html)
                self.assertEqual('Ma commission admin' in html, role == 'admin')
                from flask import url_for
                self.assertEqual(f'href="{url_for("commission_settings")}"' in html, role == 'admin')
                self.assertIn('177.13', html)

    def test_saves_only_future_rate(self):
        conn = MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        with patch.object(crm, 'get_db', return_value=conn), patch.object(crm, 'ensure_commissions_schema'):
            response = self.client().post('/admin/commissions', data=dict(
                csrf_token='test', commercial_id=7, commission_rate='35,50', direct_commission_rate='20'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(cur.execute.call_args.args[1], (Decimal('35.50'), Decimal('20'), 7))
        self.assertNotIn('revenus', cur.execute.call_args.args[0])

    def test_commercial_cannot_view_another_commercial_commissions(self):
        conn = MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        cur.fetchall.return_value = []
        with patch.object(crm, 'get_db', return_value=conn), patch.object(crm, 'ensure_commissions_schema'), \
             patch.object(crm, 'render_template', return_value='commissions'):
            response = self.client('commercial').get('/commissions?commercial=Bob&year=2026')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(cur.execute.call_args.args[1], (2026, 'Alice'))

    def test_route_summary_hides_admin_amounts_from_commercial(self):
        for role in ('admin', 'commercial'):
            conn = MagicMock()
            cur = conn.cursor.return_value.__enter__.return_value
            revenue_rows = [dict(
                id=1, date=date(2026, 1, 1), commercial='Alice', montant=650,
                commission_rate=30, aleo_rate=70, client_id=None, client_name='Dossier test')]
            cur.fetchall.side_effect = [revenue_rows, [dict(name='Alice')]] if role == 'admin' else [revenue_rows]
            with patch.object(crm, 'get_db', return_value=conn), patch.object(crm, 'ensure_commissions_schema'), \
                 patch.object(crm, 'render_template', return_value='ok') as render:
                response = self.client(role).get('/commissions?year=2026')
            self.assertEqual(response.status_code, 200)
            context = render.call_args.kwargs
            self.assertEqual('admin' in context['summary']['total'], role == 'admin')
            self.assertEqual('admin_amount' in context['revenues'][0], role == 'admin')
            with crm.app.test_request_context('/'):
                html = crm.app.jinja_env.get_template('commissions.html').render(
                    **context, current_user=dict(id=1, role=role, username='Alice'), available_endpoints=[], csrf_token='test')
            self.assertIn('Janvier', html)
            self.assertIn('195.00', html)
            self.assertEqual('65.00 €' in html, role == 'admin')

    def test_accounting_export_period_and_commercial_scope(self):
        from io import BytesIO
        for role, query, expected in [
            ('admin', 'year=2026', (2026,)),
            ('admin', 'year=2026&month=12&commercial=Bob', (2026, 12, 'Bob')),
            ('commercial', 'year=2026&month=1&commercial=Bob', (2026, 1, 'Alice')),
        ]:
            conn = MagicMock()
            cur = conn.cursor.return_value.__enter__.return_value
            cur.fetchall.return_value = []
            with patch.object(crm, 'get_db', return_value=conn), patch.object(crm, 'ensure_commissions_schema'), \
                 patch.object(crm, 'accounting_pdf', return_value=BytesIO(b'%PDF-test')) as export:
                response = self.client(role).get('/commissions/export.pdf?' + query)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.mimetype, 'application/pdf')
            self.assertEqual(cur.execute.call_args.args[1], expected)
            self.assertEqual(export.call_args.args[3], role == 'admin')
            self.assertEqual(response.headers['Cache-Control'], 'private, no-store')

    def test_accounting_export_rejects_invalid_periods_and_roles(self):
        with patch.object(crm, 'get_db') as db:
            for query in ('year=0', 'year=abc', 'year=10000', 'month=0', 'month=13', 'month=x'):
                self.assertEqual(self.client().get('/commissions/export.pdf?' + query).status_code, 400)
            self.assertEqual(self.client('other').get('/commissions/export.pdf').status_code, 403)
            db.assert_not_called()


if __name__ == '__main__':
    unittest.main()
