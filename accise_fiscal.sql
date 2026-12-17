-- Phase 4. Append-only snapshots, no automatic approval.
CREATE TABLE IF NOT EXISTS accise_regles (
 id BIGSERIAL PRIMARY KEY, code TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0),
 auteur INTEGER NOT NULL REFERENCES users(id), instant TIMESTAMPTZ NOT NULL DEFAULT now(),
 statut TEXT NOT NULL CHECK(statut IN ('brouillon','verification','valide','archive')),
 definition JSONB NOT NULL, motif TEXT NOT NULL, UNIQUE(code,version)
);
CREATE TABLE IF NOT EXISTS accise_etudes (
 id BIGSERIAL PRIMARY KEY, dossier_id BIGINT NOT NULL REFERENCES accise_dossiers(id),
 exercice_id BIGINT NOT NULL REFERENCES accise_exercices(id),
 auteur INTEGER NOT NULL REFERENCES users(id), instant TIMESTAMPTZ NOT NULL DEFAULT now(),
 empreinte TEXT NOT NULL, moteur TEXT NOT NULL,
 sources JSONB NOT NULL, parametres JSONB NOT NULL, resultat JSONB NOT NULL,
 simulation BOOLEAN NOT NULL, echeance DATE
);
CREATE INDEX IF NOT EXISTS accise_etudes_ex ON accise_etudes(dossier_id,exercice_id,simulation,id DESC);
