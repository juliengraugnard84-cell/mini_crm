import os
os.environ['LOCAL_MODE'] = '1'
import unittest
from decimal import Decimal
from unittest.mock import MagicMock, patch
import app as crm
from dashboard_revenue import dashboard_revenue


class DashboardRevenueTests(unittest.TestCase):
    def build(self, role='admin', rows=None):
        conn = MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        cur.fetchall.return_value = rows or []
        result = dashboard_revenue(conn, dict(role=role, username='Alice'), 2026)
        return result, cur

    def test_months_and_people_reconcile_without_rounding_drift(self):
        ca, cur = self.build(rows=[dict(commercial='Alice', month=1, amount=Decimal('100.10')),
                                   dict(commercial='Bob', month=1, amount=Decimal('200.20')),
                                   dict(commercial='Alice', month=12, amount=Decimal('0.05'))])
        self.assertEqual(len(ca['monthly']), 12)
        self.assertEqual(ca['monthly'][0], Decimal('300.30'))
        self.assertEqual(ca['monthly'][1], 0)
        self.assertEqual(ca['total'], Decimal('300.35'))
        self.assertEqual(ca['total'], sum(p['total'] for p in ca['people']))
        self.assertEqual(cur.execute.call_args.args[1], (2026,))

    def test_commercial_is_filtered_in_sql(self):
        ca, cur = self.build('commercial', [dict(commercial='Alice', month=2, amount=Decimal('12'))])
        query, params = cur.execute.call_args.args
        self.assertIn('AND commercial=%s', query)
        self.assertEqual(params, (2026, 'Alice'))
        with crm.app.test_request_context('/dashboard'):
            html = crm.app.jinja_env.get_template('dashboard_revenue.html').render(
                dashboard_ca=ca, current_user=dict(role='commercial'))
        self.assertIn('Mon chiffre d’affaires', html)
        self.assertNotIn('CA par commercial et par mois', html)

    def test_render_admin_curves_and_tables_and_empty_year(self):
        for rows in ([], [dict(commercial='<Alice>', month=1, amount=Decimal('10.25'))]):
            ca, _ = self.build(rows=rows)
            with crm.app.test_request_context('/dashboard'):
                html = crm.app.jinja_env.get_template('dashboard_revenue.html').render(
                    dashboard_ca=ca, current_user=dict(role='admin'))
            self.assertIn('CA par mois', html)
            self.assertIn('CA par commercial et par mois', html)
            self.assertIn('<polyline', html)
            self.assertNotIn('<Alice>', html)
            self.assertIn('Décembre', html)

    def test_invalid_year_rejected_before_dashboard_query(self):
        client=crm.app.test_client()
        with client.session_transaction() as s:
            s['user']=dict(id=1,username='Alice',role='admin')
        with patch.object(crm,'session_user_is_active',return_value=True), patch.object(crm,'get_db') as db:
            self.assertEqual(client.get('/dashboard?year=bad').status_code,400)
            db.assert_not_called()


if __name__ == '__main__':
    unittest.main()
