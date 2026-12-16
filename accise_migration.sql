-- Phase 1. Explicit, additive migration, run in a single transaction.
CREATE TABLE IF NOT EXISTS accise_dossiers (
    id BIGSERIAL PRIMARY KEY,
    entreprise TEXT NOT NULL CHECK (btrim(entreprise) <> ''),
    siren TEXT CHECK (siren ~ '^[0-9]{9}$'),
    secteur TEXT NOT NULL DEFAULT '',
    ouverture DATE NOT NULL,
    statut TEXT NOT NULL DEFAULT 'nouveau' CHECK (statut IN
        ('nouveau','attente','recu','incomplet','analyse','clos')),
    limite DATE, source_limite TEXT,
    profil JSONB NOT NULL DEFAULT '{}',
    revision INTEGER NOT NULL DEFAULT 1,
    cree_par INTEGER NOT NULL REFERENCES users(id),
    cree_le TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (limite IS NULL OR NULLIF(btrim(source_limite),'') IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS accise_siren ON accise_dossiers(siren);
CREATE INDEX IF NOT EXISTS accise_urgences ON accise_dossiers(limite,statut);
CREATE TABLE IF NOT EXISTS accise_clients (
    dossier_id BIGINT NOT NULL REFERENCES accise_dossiers(id),
    client_id INTEGER NOT NULL REFERENCES crm_clients(id) ON DELETE CASCADE,
    PRIMARY KEY (dossier_id,client_id)
);
CREATE INDEX IF NOT EXISTS accise_client_idx ON accise_clients(client_id);
CREATE TABLE IF NOT EXISTS accise_etablissements (
    id BIGSERIAL PRIMARY KEY, dossier_id BIGINT NOT NULL REFERENCES accise_dossiers(id),
    siret TEXT NOT NULL CHECK (siret ~ '^[0-9]{14}$'),
    nom TEXT NOT NULL, adresse TEXT NOT NULL, activite TEXT,
    UNIQUE (dossier_id,siret), UNIQUE (dossier_id,id)
);
CREATE INDEX IF NOT EXISTS accise_siret ON accise_etablissements(siret);
CREATE TABLE IF NOT EXISTS accise_compteurs (
    id BIGSERIAL PRIMARY KEY, dossier_id BIGINT NOT NULL,
    etablissement_id BIGINT NOT NULL,
    reference TEXT NOT NULL, adresse TEXT NOT NULL, segment TEXT, puissance TEXT,
    activite TEXT, debut DATE, fin DATE, mwh NUMERIC(18,6) CHECK (mwh >= 0),
    pieces TEXT NOT NULL CHECK (pieces IN ('à vérifier','incomplètes','reçues')),
    FOREIGN KEY (dossier_id,etablissement_id) REFERENCES accise_etablissements(dossier_id,id),
    UNIQUE (dossier_id,reference), UNIQUE (dossier_id,id),
    CHECK (fin >= debut)
);
CREATE TABLE IF NOT EXISTS accise_contrats (
    id BIGSERIAL PRIMARY KEY, dossier_id BIGINT NOT NULL, compteur_id BIGINT NOT NULL,
    fournisseur TEXT NOT NULL, titulaire TEXT NOT NULL, debut DATE NOT NULL, fin DATE,
    FOREIGN KEY (dossier_id,compteur_id) REFERENCES accise_compteurs(dossier_id,id),
    UNIQUE (dossier_id,compteur_id,debut), CHECK (fin >= debut)
);
CREATE TABLE IF NOT EXISTS accise_exercices (
    id BIGSERIAL PRIMARY KEY, dossier_id BIGINT NOT NULL REFERENCES accise_dossiers(id),
    debut DATE NOT NULL, fin DATE NOT NULL, CHECK (fin >= debut),
    UNIQUE (dossier_id,debut)
);
CREATE TABLE IF NOT EXISTS accise_historique (
    id BIGSERIAL PRIMARY KEY, dossier_id BIGINT NOT NULL REFERENCES accise_dossiers(id),
    auteur INTEGER NOT NULL REFERENCES users(id), instant TIMESTAMPTZ NOT NULL DEFAULT now(),
    operation TEXT NOT NULL, avant JSONB, apres JSONB NOT NULL,
    motif TEXT NOT NULL, version_regle TEXT
);
CREATE INDEX IF NOT EXISTS accise_journal ON accise_historique(dossier_id,id DESC);
