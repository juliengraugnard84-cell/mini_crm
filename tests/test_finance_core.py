import unittest
from datetime import date
from decimal import Decimal
from finance_core import money,positive,schedule,period,summarize,invoice_state


class FinanceCoreTests(unittest.TestCase):
    def test_schedule_and_parameterization(self):
        settings=dict(billing_offset=1,payment_offset=2,payment_day=5)
        self.assertEqual(schedule(date(2026,9,30),settings),(date(2026,10,1),date(2026,11,5)))
        self.assertEqual(schedule(date(2026,12,31),settings),(date(2027,1,1),date(2027,2,5)))
        settings.update(payment_day=15,payment_offset=3)
        self.assertEqual(schedule('2026-09-10',settings)[1],date(2026,12,15))
        self.assertEqual(schedule(None,settings),(None,None))

    def test_money(self):
        self.assertEqual(money('0.005'),Decimal('.01'))
        self.assertEqual(positive('1 234,56'),Decimal('1234.56'))
        for value in ('NaN','Infinity','-Infinity','bad',None):
            with self.assertRaises(ValueError):
                money(value)
        for value in ('0','-1'):
            with self.assertRaises(ValueError):
                positive(value)

    def test_period(self):
        self.assertEqual(period({'year':'2028','month':'2'}),(date(2028,2,1),date(2028,2,29)))
        self.assertEqual(period({'year':'2026'}),(date(2026,1,1),date(2026,12,31)))
        for args in ({'month':'13'},{'year':'0'},{'start':'2026-12-01','end':'2026-11-01'}):
            with self.assertRaises(ValueError):
                period(args)

    def test_ca_deduplicated(self):
        rows=[dict(revenue_id=1,category=c,ca=Decimal(650),amount=a) for c,a in [('clients',Decimal(195)),('team',Decimal(65))]]
        total=summarize(rows)
        self.assertEqual(total['ca'],650)
        self.assertEqual(total['amount'],260)

    def test_payment_status(self):
        inv=dict(status='issued',total=Decimal(100),due_on=date(2026,11,5))
        self.assertEqual(invoice_state(inv,50,date(2026,11,1)),'Partiellement réglée')
        self.assertEqual(invoice_state(inv,50,date(2026,11,6)),'En retard')
        self.assertEqual(invoice_state(inv,100,date(2026,11,6)),'Réglée')


if __name__=='__main__':
    unittest.main()
