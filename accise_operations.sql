CREATE TABLE IF NOT EXISTS accise_operations (
 id BIGSERIAL PRIMARY KEY, dossier_id BIGINT NOT NULL REFERENCES accise_dossiers(id),
 auteur INTEGER NOT NULL REFERENCES users(id), instant TIMESTAMPTZ NOT NULL DEFAULT now(),
 jour DATE NOT NULL, nature TEXT NOT NULL, motif TEXT NOT NULL, details JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS accise_suivi ON accise_operations(dossier_id,id);
