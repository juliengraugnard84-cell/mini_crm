# Base de données, phase 1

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
