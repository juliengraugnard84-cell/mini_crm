-- Phase 5. Original files, human decisions and generated packages are immutable.
CREATE TABLE IF NOT EXISTS accise_modeles (
 id BIGSERIAL PRIMARY KEY, famille TEXT NOT NULL, millesime INTEGER NOT NULL,
 reference TEXT NOT NULL, cerfa TEXT NOT NULL, url TEXT NOT NULL,
 sha256 TEXT NOT NULL UNIQUE, pdf BYTEA NOT NULL, notice INTEGER NOT NULL,
 inventaire JSONB NOT NULL, correspondance JSONB NOT NULL,
 auteur INTEGER REFERENCES users(id), instant TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS accise_revisions_modeles (
 id BIGSERIAL PRIMARY KEY, modele_id BIGINT NOT NULL REFERENCES accise_modeles(id),
 auteur INTEGER NOT NULL REFERENCES users(id), instant TIMESTAMPTZ NOT NULL DEFAULT now(),
 valide BOOLEAN NOT NULL, debut DATE NOT NULL, fin DATE NOT NULL CHECK(fin>=debut),
 regimes JSONB NOT NULL, motif TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS accise_revue_modele ON accise_revisions_modeles(modele_id,id DESC);
CREATE TABLE IF NOT EXISTS accise_declarations (
 id BIGSERIAL PRIMARY KEY, dossier_id BIGINT NOT NULL REFERENCES accise_dossiers(id),
 etude_id BIGINT NOT NULL REFERENCES accise_etudes(id), auteur INTEGER NOT NULL REFERENCES users(id),
 instant TIMESTAMPTZ NOT NULL DEFAULT now(), valide BOOLEAN NOT NULL DEFAULT FALSE,
 precedent BIGINT REFERENCES accise_declarations(id), motif TEXT NOT NULL,
 sources JSONB NOT NULL, saisie JSONB NOT NULL, donnees JSONB NOT NULL,
 fichiers BYTEA NOT NULL, sha256 TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS accise_declaration_etude ON accise_declarations(dossier_id,etude_id,id DESC);
