CREATE TABLE IF NOT EXISTS accise_controles (
    id BIGSERIAL PRIMARY KEY,
    dossier_id BIGINT NOT NULL,
    document_id BIGINT NOT NULL,
    revision_document INTEGER NOT NULL,
    ligne INTEGER NOT NULL CHECK (ligne BETWEEN 1 AND 500),
    version INTEGER NOT NULL CHECK (version > 0),
    auteur INTEGER NOT NULL REFERENCES users(id),
    instant TIMESTAMPTZ NOT NULL DEFAULT now(),
    statut TEXT NOT NULL CHECK (statut IN ('brouillon','valide','ecarte')),
    motif TEXT NOT NULL,
    sources JSONB NOT NULL, saisie JSONB NOT NULL, contexte JSONB NOT NULL,
    moteur TEXT NOT NULL, version_reglementaire TEXT,
    FOREIGN KEY (dossier_id,document_id) REFERENCES accise_documents(dossier_id,id),
    UNIQUE(document_id,ligne,version)
);
CREATE INDEX IF NOT EXISTS accise_controles_dossier ON accise_controles(dossier_id,document_id,ligne,version DESC);
