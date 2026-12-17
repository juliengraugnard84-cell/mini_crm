-- Phase 6: no settings row means disabled. Prices in USD per million tokens.
CREATE TABLE IF NOT EXISTS accise_ia_parametres (
 id BIGSERIAL PRIMARY KEY, instant TIMESTAMPTZ NOT NULL DEFAULT now(),
 auteur INTEGER NOT NULL REFERENCES users(id), actif BOOLEAN NOT NULL,
 modele TEXT NOT NULL, plafond NUMERIC(18,6) NOT NULL CHECK(plafond>=0),
 entree NUMERIC(18,6) NOT NULL CHECK(entree>=0), sortie NUMERIC(18,6) NOT NULL CHECK(sortie>=0),
 motif TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS accise_couts_api (
 id BIGSERIAL PRIMARY KEY, instant TIMESTAMPTZ NOT NULL DEFAULT now(),
 mois DATE NOT NULL, dossier_id BIGINT NOT NULL REFERENCES accise_dossiers(id),
 document_id BIGINT, page INTEGER, auteur INTEGER NOT NULL REFERENCES users(id),
 parametres BIGINT NOT NULL REFERENCES accise_ia_parametres(id),
 modele TEXT NOT NULL, operation TEXT NOT NULL, cle CHAR(64) NOT NULL,
 contexte TEXT NOT NULL, version TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE,
 statut TEXT NOT NULL CHECK(statut IN ('reserve','termine','refuse','incertain')),
 maximum NUMERIC(24,9) NOT NULL CHECK(maximum>0), cout NUMERIC(24,9) CHECK(cout>=0),
 jetons_entree BIGINT, jetons_sortie BIGINT, resultat JSONB,
 FOREIGN KEY (dossier_id,document_id) REFERENCES accise_documents(dossier_id,id)
);
CREATE INDEX IF NOT EXISTS accise_ia_mois ON accise_couts_api(mois);
CREATE INDEX IF NOT EXISTS accise_ia_cache ON accise_couts_api(dossier_id,cle,statut);
CREATE TABLE IF NOT EXISTS accise_assistant (
 id BIGSERIAL PRIMARY KEY, auteur INTEGER NOT NULL REFERENCES users(id),
 instant TIMESTAMPTZ NOT NULL DEFAULT now(), dossier_id BIGINT NOT NULL REFERENCES accise_dossiers(id),
 empreinte TEXT NOT NULL, question TEXT NOT NULL, reponse TEXT NOT NULL,
 operation TEXT NOT NULL, appel_id BIGINT REFERENCES accise_couts_api(id)
);
CREATE INDEX IF NOT EXISTS accise_dialogue ON accise_assistant(dossier_id,id DESC);
