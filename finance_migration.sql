-- Additive migration. Run through migrate_finance.py after a verified pg_dump.
ALTER TABLE revenus ADD COLUMN IF NOT EXISTS commission_amount_override NUMERIC(16,2) CHECK(commission_amount_override>=0);
ALTER TABLE revenus ADD COLUMN IF NOT EXISTS admin_amount_override NUMERIC(16,2) CHECK(admin_amount_override>=0);
CREATE TABLE IF NOT EXISTS finance_settings (
 id INTEGER PRIMARY KEY CHECK(id=1), admin_id INTEGER REFERENCES users(id),
 billing_offset INTEGER NOT NULL DEFAULT 1 CHECK(billing_offset BETWEEN 0 AND 24),
 payment_offset INTEGER NOT NULL DEFAULT 2 CHECK(payment_offset BETWEEN 0 AND 24),
 payment_day INTEGER NOT NULL DEFAULT 5 CHECK(payment_day BETWEEN 1 AND 28),
 recipient JSONB NOT NULL DEFAULT '{}'
);
INSERT INTO finance_settings(id) VALUES(1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS finance_profiles (
 user_id INTEGER PRIMARY KEY REFERENCES users(id), details JSONB NOT NULL DEFAULT '{}',
 prefix TEXT NOT NULL DEFAULT 'F', next_number INTEGER NOT NULL DEFAULT 1 CHECK(next_number>0),
 last_issued DATE
);
CREATE TABLE IF NOT EXISTS finance_entries (
 id BIGSERIAL PRIMARY KEY, revenue_id INTEGER NOT NULL REFERENCES revenus(id),
 user_id INTEGER NOT NULL REFERENCES users(id), category TEXT NOT NULL CHECK(category IN ('clients','team')),
 amount NUMERIC(16,2) NOT NULL CHECK(amount>=0),
 legacy_status TEXT NOT NULL DEFAULT 'to_invoice',
 UNIQUE(revenue_id,category)
);
CREATE TABLE IF NOT EXISTS finance_contracts (
 revenue_id INTEGER PRIMARY KEY REFERENCES revenus(id), partner TEXT, reference TEXT,
 starts_on DATE, ends_on DATE, billing_on DATE, payable_on DATE, comments TEXT,
 CHECK(ends_on IS NULL OR starts_on IS NULL OR ends_on>=starts_on)
);
CREATE TABLE IF NOT EXISTS finance_invoices (
 id BIGSERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), number TEXT,
 kind TEXT NOT NULL CHECK(kind IN ('standard','deposit','balance','credit')),
 original_id BIGINT REFERENCES finance_invoices(id),
 status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','issued','cancelled')),
 issued_on DATE NOT NULL, due_on DATE NOT NULL, period TEXT NOT NULL,
 issuer JSONB NOT NULL, recipient JSONB NOT NULL,
 vat_rate NUMERIC(5,2) NOT NULL CHECK(vat_rate BETWEEN 0 AND 100),
 net NUMERIC(16,2) NOT NULL, tax NUMERIC(16,2) NOT NULL, total NUMERIC(16,2) NOT NULL,
 UNIQUE(user_id,number), CHECK(due_on>=issued_on),
 CHECK((kind='credit')=(original_id IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS finance_invoice_lines (
 id BIGSERIAL PRIMARY KEY, invoice_id BIGINT NOT NULL REFERENCES finance_invoices(id),
 entry_id BIGINT REFERENCES finance_entries(id), label TEXT NOT NULL,
 category TEXT NOT NULL, amount NUMERIC(16,2) NOT NULL,
 snapshot JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS finance_lines_entry ON finance_invoice_lines(entry_id);
CREATE TABLE IF NOT EXISTS finance_payments (
 id BIGSERIAL PRIMARY KEY, invoice_id BIGINT NOT NULL REFERENCES finance_invoices(id),
 amount NUMERIC(16,2) NOT NULL CHECK(amount<>0), paid_on DATE NOT NULL,
 reference TEXT NOT NULL, UNIQUE(invoice_id,reference)
);
CREATE TABLE IF NOT EXISTS finance_adjustments (
 id BIGSERIAL PRIMARY KEY, entry_id BIGINT NOT NULL REFERENCES finance_entries(id),
 kind TEXT NOT NULL CHECK(kind IN ('clawback','regularization')),
 amount NUMERIC(16,2) NOT NULL CHECK(amount>0),
 status TEXT NOT NULL CHECK(status IN ('announced','disputed','confirmed','cancelled','refunded','regularized')),
 effective_on DATE NOT NULL, reason TEXT NOT NULL, evidence_key TEXT, comments TEXT,
 invoice_id BIGINT REFERENCES finance_invoices(id)
);
CREATE TABLE IF NOT EXISTS finance_audit (
 id BIGSERIAL PRIMARY KEY, changed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 actor TEXT NOT NULL, entity TEXT NOT NULL, entity_id TEXT NOT NULL,
 old_value JSONB, new_value JSONB
);
CREATE TABLE IF NOT EXISTS finance_merges (
 source_id INTEGER PRIMARY KEY REFERENCES users(id), target_id INTEGER NOT NULL REFERENCES users(id),
 source_name TEXT NOT NULL, merged_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE OR REPLACE FUNCTION finance_audit_change() RETURNS trigger AS $$
BEGIN
 INSERT INTO finance_audit(actor,entity,entity_id,old_value,new_value)
 VALUES(COALESCE(NULLIF(current_setting('crm.actor',true),''),'system/legacy'),TG_TABLE_NAME,
 COALESCE(to_jsonb(NEW)->>'id',to_jsonb(OLD)->>'id',to_jsonb(NEW)->>'user_id',to_jsonb(NEW)->>'revenue_id','1'),
 CASE WHEN TG_OP='INSERT' THEN NULL ELSE to_jsonb(OLD) END,
 CASE WHEN TG_OP='DELETE' THEN NULL ELSE to_jsonb(NEW) END);
 RETURN COALESCE(NEW,OLD);
END; $$ LANGUAGE plpgsql;
DO $$ DECLARE t TEXT; BEGIN
 FOREACH t IN ARRAY ARRAY['revenus','finance_entries','finance_contracts','finance_settings','finance_profiles',
 'finance_invoices','finance_invoice_lines','finance_payments','finance_adjustments','finance_merges'] LOOP
 EXECUTE format('DROP TRIGGER IF EXISTS finance_audit_trigger ON %I',t);
 EXECUTE format('CREATE TRIGGER finance_audit_trigger AFTER INSERT OR UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION finance_audit_change()',t);
 END LOOP;
END $$;
CREATE OR REPLACE FUNCTION finance_sync_revenue() RETURNS trigger AS $$
DECLARE beneficiary INTEGER; admin_user INTEGER; actor TEXT;
BEGIN
 IF TG_OP='UPDATE' AND (NEW.montant,NEW.commission_rate,NEW.aleo_rate,NEW.commission_amount_override,NEW.admin_amount_override)
    IS DISTINCT FROM (OLD.montant,OLD.commission_rate,OLD.aleo_rate,OLD.commission_amount_override,OLD.admin_amount_override) THEN
   IF EXISTS(SELECT 1 FROM finance_entries e JOIN finance_invoice_lines l ON l.entry_id=e.id WHERE e.revenue_id=NEW.id) THEN
     RAISE EXCEPTION 'Revenu facturé : correction par avoir ou régularisation requise';
   END IF;
 END IF;
 SELECT id INTO beneficiary FROM users WHERE username=NEW.commercial;
 SELECT admin_id INTO admin_user FROM finance_settings WHERE id=1;
 IF NEW.montant>=0 AND NEW.commission_rate IS NOT NULL AND NEW.aleo_rate IS NOT NULL AND beneficiary IS NOT NULL THEN
   INSERT INTO finance_entries(revenue_id,user_id,category,amount,legacy_status)
   VALUES(NEW.id,beneficiary,'clients',COALESCE(NEW.commission_amount_override,round(NEW.montant::numeric*NEW.commission_rate/100,2)),COALESCE(NEW.payment_status,'to_invoice'))
   ON CONFLICT(revenue_id,category) DO UPDATE SET amount=excluded.amount,user_id=excluded.user_id,legacy_status=excluded.legacy_status;
 END IF;
 IF admin_user IS NOT NULL AND NEW.montant>=0 THEN
   INSERT INTO finance_entries(revenue_id,user_id,category,amount)
   VALUES(NEW.id,admin_user,'team',COALESCE(NEW.admin_amount_override,round(NEW.montant::numeric*0.10,2)))
   ON CONFLICT(revenue_id,category) DO UPDATE SET amount=excluded.amount;
 END IF;
 RETURN NEW;
END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS finance_sync_trigger ON revenus;
CREATE TRIGGER finance_sync_trigger AFTER INSERT OR UPDATE ON revenus FOR EACH ROW EXECUTE FUNCTION finance_sync_revenue();
CREATE TABLE IF NOT EXISTS finance_monthly_runs (
 period DATE PRIMARY KEY, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 snapshot JSONB NOT NULL
);
