-- Additive phase 2. Originals are immutable; edits use an audited revision or a new row.
CREATE TABLE IF NOT EXISTS accise_documents (
 id BIGSERIAL PRIMARY KEY,
 dossier_id BIGINT NOT NULL REFERENCES accise_dossiers(id),
 auteur INTEGER NOT NULL REFERENCES users(id),
 cree_le TIMESTAMPTZ NOT NULL DEFAULT now(),
 nom TEXT NOT NULL, extension TEXT NOT NULL, taille BIGINT NOT NULL CHECK(taille>0),
 cle TEXT NOT NULL UNIQUE, sha256 CHAR(64) NOT NULL,
 archive_id BIGINT, precedent_id BIGINT, version INTEGER NOT NULL DEFAULT 1,
 revision INTEGER NOT NULL DEFAULT 1,
 etat TEXT NOT NULL DEFAULT 'actif' CHECK(etat IN ('actif','remplace','retire')),
 categorie TEXT NOT NULL DEFAULT 'inconnu',
 fournisseur TEXT, numero TEXT, annee INTEGER CHECK(annee BETWEEN 1900 AND 2200),
 etablissement_id BIGINT, compteur_id BIGINT, exercice_id BIGINT,
 verifie BOOLEAN NOT NULL DEFAULT FALSE,
 UNIQUE (dossier_id,id),
 FOREIGN KEY (dossier_id,archive_id) REFERENCES accise_documents(dossier_id,id),
 FOREIGN KEY (dossier_id,precedent_id) REFERENCES accise_documents(dossier_id,id),
 FOREIGN KEY (dossier_id,etablissement_id) REFERENCES accise_etablissements(dossier_id,id),
 FOREIGN KEY (dossier_id,compteur_id) REFERENCES accise_compteurs(dossier_id,id),
 FOREIGN KEY (exercice_id) REFERENCES accise_exercices(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS accise_doc_actif ON accise_documents(dossier_id,sha256) WHERE etat='actif';
CREATE INDEX IF NOT EXISTS accise_doc_numero ON accise_documents(dossier_id,numero);
CREATE TABLE IF NOT EXISTS accise_extractions (
 document_id BIGINT PRIMARY KEY REFERENCES accise_documents(id),
 pages JSONB NOT NULL, empreinte CHAR(64), proposition JSONB NOT NULL,
 moteur TEXT NOT NULL, cree_le TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS accise_extrait_hash ON accise_extractions(empreinte);
CREATE TABLE IF NOT EXISTS accise_jobs (
 document_id BIGINT PRIMARY KEY REFERENCES accise_documents(id),
 statut TEXT NOT NULL DEFAULT 'attente' CHECK(statut IN ('attente','traitement','termine','erreur','annule')),
 essais INTEGER NOT NULL DEFAULT 0, erreur TEXT, position_zip INTEGER NOT NULL DEFAULT 0,
 doublons INTEGER NOT NULL DEFAULT 0, total_zip INTEGER NOT NULL DEFAULT 0,
 maj TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS accise_file ON accise_jobs(statut,maj);
