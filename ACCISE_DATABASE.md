# Base de données de Synergy Accise

## Phase 8 · contrôle de restauration

Aucune nouvelle migration. Le test de restauration crée une archive PostgreSQL en mémoire du seul schéma synthétique. Il renomme temporairement ce schéma, restaure les données dans la transaction et vérifie les vingt tables, le lien client et la consommation décimale. Après annulation de la transaction il réapplique les migrations sur le schéma synthétique initial et rouvre la fiche. Cette opération ne couvre pas les originaux hors base.

## Suivi · phase 7

La migration additive accise_operations.sql crée accise_operations avec un index par dossier et identifiant. Chaque saisie ajoute une ligne datée, auteur, nature, motif et détails JSONB. Les valeurs décimales sont conservées sous forme de chaînes puis relues avec Decimal. Les références de versement sont propres au dossier. Une correction explicite remplace le montant dans le cumul et conserve l’écriture précédente.

Les dernières versions du contrat, des courriers par type et des projections par compteur et année sont utilisées. Les événements facture conservent l’identifiant du brouillon Finance et la révision du dossier. Les exports laissent une empreinte SHA-256 et un manifeste dans accise_historique. Les archives ne sont pas conservées en base.

## Assistant · phase 6

La migration additive accise_ai.sql ajoute trois tables. Aucune ligne de configuration ne signifie que l’API est inactive.

- accise_ia_parametres conserve les révisions de la configuration et leur auteur, le modèle, le budget et les tarifs saisis en USD. La clé reste hors base.
- accise_couts_api associe chaque réservation à un mois civil de Paris, une version de configuration et un dossier. Pour une pièce, la clé étrangère composite contrôle le dossier. Le registre conserve les jetons connus, le montant estimé, le statut, l’empreinte de la demande et les seuls éléments de réponse acceptés. Une confirmation possède un identifiant unique. Les coûts sont calculés en Decimal et enregistrés en NUMERIC.
- accise_assistant rattache les échanges à leur auteur, leur dossier et leur contexte. Les propositions distantes et lectures en cache renvoient à leur demande. Les réponses périmées restent en base et sont masquées à l’écran. L’historique ne modifie aucune validation métier.

## Déclarations · phase 5

accise_cerfa.sql ajoute trois tables. accise_modeles conserve les originaux en BYTEA, la référence, la notice intégrée, l’empreinte, la source, la date d’import et la carte des champs. accise_revisions_modeles conserve les décisions de revue, dates de clôture et régimes couverts. accise_declarations rattache des versions successives à une étude et un dossier, avec auteur, motif, identifiants des contrôles, décisions, reports et ZIP privé vérifié par SHA-256. Une validation reprend les octets exacts du brouillon. Une correction crée une nouvelle ligne et rend le précédent export caduc. Prévoir la croissance des sauvegardes PostgreSQL, notamment pour les exercices multisites.

## Fiscalité · phase 4

accise_fiscal.sql crée accise_regles et accise_etudes sans précharger de règles. La paire code et version est unique. Une transition crée une ligne horodatée avec auteur, motif et définition JSONB. La dernière version seule peut être utilisée. Une étude conserve les références de contrôle, le dossier, l’exercice, les règles sélectionnées, les postes saisis, les hypothèses, le résultat, le moteur et l’échéance. Les nombres décimaux sont sérialisés sans passage par des flottants. Les simulations enregistrées ont leur propre historique. Les essais libres ne sont pas persistés.

## Contrôles de phase 3

Le script accise_controls.sql ajoute accise_controles. Chaque écriture crée une version unique par pièce et ligne avec auteur, horodatage, statut, motif, révision documentaire, contexte, propositions sourcées et saisie. Les décimales sont conservées sous forme de chaînes dans JSONB puis traitées en Decimal. La version réglementaire reste nulle. L’historique métier est écrit dans la même transaction sous verrou du dossier. Les cumuls sont reconstruits à la lecture et ne modifient pas les consommations manuelles.

La migration accise_migration.sql est transactionnelle via migrate_accise.py. Elle crée sept tables dans PostgreSQL et ne modifie aucune ligne du CRM. L’installation répétée sur cette version est idempotente. Une évolution du schéma exigera une migration distincte.

| Table | Fonction et intégrité |
|---|---|
| accise_dossiers | Entreprise, SIREN, activité, ouverture, statut, date et source du rappel, profil JSONB, auteur, révision |
| accise_clients | Liaison multiple à crm_clients. Une suppression CRM retire la liaison et conserve le dossier fiscal et ses instantanés |
| accise_etablissements | SIRET unique par dossier et contrôle du SIREN dans le service |
| accise_compteurs | Référence unique par dossier, site du même dossier, dates et MWh NUMERIC(18,6) |
| accise_contrats | Fournisseur, titulaire, dates inclusives et compteur du même dossier |
| accise_exercices | Périodes inclusives, y compris les exercices décalés |
| accise_historique | Auteur, instant, nature, valeurs avant et après, motif, version réglementaire vide en phase 1 |

La création prend un verrou transactionnel partagé entre créations pour contrôler les doublons. Les autres écritures verrouillent la ligne du dossier et contrôlent sa révision. Les contrôles de chevauchement reposent sur ce verrou et les intervalles PostgreSQL. Passer par les services du module pour conserver les contrôles et la traçabilité.

Sauvegarde et retour arrière dans ACCISE_DEPLOYMENT.md. Les identifiants sont vérifiés en longueur et en cohérence, sans certification de leur existence.

## Phase 2 · pièces et extraction

Le même script applique aussi accise_documents.sql dans la transaction de migration.

| Table | Fonction |
|---|---|
| accise_documents | Identifiant du dossier, auteur du dépôt, empreinte SHA-256, clé privée, format, version, original précédent, archive parente, statut du document et classement corrigé |
| accise_extractions | Texte par page ou feuille, méthode, empreinte du texte normalisé, proposition automatique et version du moteur |
| accise_jobs | File persistante, tentatives, progression dans le ZIP, compte des doublons, erreurs et reprise |

Une empreinte binaire active est unique par dossier. Les correspondances de texte et de numéro sont indicatives. Les retraits sont logiques et les anciennes versions restent consultables. Aucun effacement physique automatique. Le dossier et le compteur sont liés par une clé composite, les liens aux exercices sont en outre vérifiés par le service. Les modifications documentaires figurent dans accise_historique.
