# Journal des changements

## 17 décembre 2026 · Synergy Accise · phase 2 locale

Depuis « Documents et analyse », l’administrateur importe plusieurs PDF, ZIP, XLSX, XLS, CSV, JPEG ou PNG, suit leur lecture, vérifie les suggestions et les doublons, corrige le classement et consulte les versions. Les scans utilisent Tesseract en français. Aucune conclusion fiscale automatique.

### Livraison c8ceae3 et suivi

- Création de accise/documents.py, accise/intake.py, accise/extract.py, accise/jobs.py, accise_documents.sql, static/accise.js, templates/accise/document.html, templates/accise/documents.html et tests/test_accise_documents.py.
- Modification de accise/__init__.py, app.py, migrate_accise.py, requirements.txt, static/accise.css, templates/accise/detail.html et tests/test_accise.py.
- Documentation mise à jour dans ACCISE_ARCHITECTURE.md, ACCISE_DATABASE.md, ACCISE_DEPLOYMENT.md, ACCISE_USER_GUIDE.md, ACCISE_SECURITY.md, ROADMAP_ACCISE.md, REGULATORY_VALIDATION.md et CHANGELOG.md.
- Migration locale additive après vérification de la sauvegarde mini-crm-local-20261216-141047-555047.zip. Ajout de accise_documents, accise_extractions et accise_jobs. Dix tables du module contrôlées.

### Recette et limites

- 177 tests réussis, aucun ignoré, dont 11 tests documentaires. Données fictives dans des schémas PostgreSQL isolés. Refus des accès directs, archives hostiles, liens signés, versions, OCR, doublons, interruption et reprise contrôlés. Les erreurs simulées de base et de stockage du CRM sont attendues.
- Lecture complémentaire d’un classeur XLS synthétique avec texte et nombre réussie. Dépôt par glisser-déposer vérifié à 640 et 1 060 pixels. Contrôles JavaScript et dépendances réussis.
- Premier essai de lot à 111 sur 120, cause non établie. Ajout de nouvelles tentatives sur erreur temporaire de fichier et test de verrouillage. Essais suivants réussis à 120 sur 120 avec extracteur simulé. La capacité OCR sur un lot réel reste à mesurer.
- Stockage S3 simulé en test. Recette sur S3 réel et mesure des ressources Render en attente d’autorisation. Aucune mise en production. Phase suivante prévue pour les données énergétiques et comptables avec traçabilité et contrôle humain.

## 16 décembre 2026 · Synergy Accise · phase 1 locale

- Ajout du Blueprint, des pages d’administration et du tableau de bord administratif.
- Création et correction de dossiers indépendants ou liés aux fiches CRM, avec historique.
- Gestion multisite et suivi des compteurs, contrats et exercices.
- Ajout d’une migration explicite avec sauvegarde pour PostgreSQL local et de tests isolés.
- Conservation de la rubrique commerciale CSPE, du CA, des commissions et des synchronisations existantes.
- Activation locale après migration. Pas de publication, d’appel IA ni de calcul fiscal.

### Fichiers

- Modifiés : app.py, local_crm.py et templates/navigation.html.
- Créés pour le module : accise/__init__.py, accise/database.py, accise/domain.py, accise_migration.sql, migrate_accise.py, static/accise.css, templates/accise/layout.html, templates/accise/home.html, templates/accise/form.html, templates/accise/detail.html et tests/test_accise.py.
- Documentation créée : AGENTS.md, ROADMAP_ACCISE.md, REGULATORY_VALIDATION.md, CHANGELOG.md, ACCISE_ARCHITECTURE.md, ACCISE_DATABASE.md, ACCISE_SECURITY.md, ACCISE_DEPLOYMENT.md et ACCISE_USER_GUIDE.md.

### Contrôles effectués

- 166 tests Python réussis sans omission, dont 8 tests Accise. Les erreurs de base et de stockage simulées pendant les tests négatifs sont attendues.
- 7 tests JavaScript de cotation et vérification JavaScript des revenus réussis.
- Migration appliquée deux fois sur schéma PostgreSQL isolé, puis installation des sept tables en local après contrôle du ZIP et du catalogue de sauvegarde.
- Authentification via le client de test Flask du CRM local, menu admin présent, réponses HTTP 200 pour le tableau de bord et la création. Aucun dossier réel ajouté.
- Chrome sans interface sur contenu fictif, zones de 640 et 1 060 pixels, sans chargement des bibliothèques distantes. Pas de débordement horizontal du contenu, formulaires valides et ouverture du panneau compteur vérifiée. Une recette sur tablette réelle reste nécessaire.

### Points ouverts

L’accès CSPE commercial préexistant a imposé l’isolation des dossiers fiscaux. La capacité Render, la disponibilité OCR et la protection du futur préfixe S3 restent à vérifier avant les traitements documentaires. Les indicateurs d’éligibilité, de montants et de coûts restent différés jusqu’à disponibilité des données validées. Prochaine étape : phase 2 de la feuille de route.
