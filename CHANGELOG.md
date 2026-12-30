# Journal des changements

## 30 décembre 2026 · Commission admin sur les dossiers personnels

La part admin est nulle sur les dossiers attribués à admin ou Julien, indépendamment du taux commercial. Les montants déjà émis et les paiements restent conservés. Une ligne admin en attente ne peut plus être facturée et un brouillon contenant une telle ligne doit être recréé. Les autres commerciaux gardent les règles existantes.

## 30 décembre 2026 · Export PDF du CA

Ajout de la date de signature au format jj/mm/aa entre le client et le paiement prévu. Les montants et la période de sélection restent inchangés.

## 28 décembre 2026 · Accise · import et vérification des pièces

Le navigateur identifie les fichiers vides ou de format non admis avant envoi. Le serveur indique le rang de la pièce refusée sans placer son nom dans la session. Une action administrateur permet de reprendre les lectures en erreur du seul dossier ouvert. L’historique conserve chaque relance.

Le lecteur tente une deuxième reconnaissance sur les images non uniformes sans résultat. La liste indique le nombre de pages traitées par OCR et signale les pages sans texte. L’aperçu suit l’orientation de la photo. Aucune migration, activation fiscale ou transmission. Voir la [recette documentaire](ACCISE_RECETTE.md).

## 28 décembre 2026 · Facturation des commerciaux

Paiement prévu le 1er du mois. Les dates s’affichent au format jj/mm/aa. Les relevés d’équipe associent chaque dossier à son commercial et détaillent les commissions individuelles avant les trois totaux de CA. La part admin reste réservée au relevé global de l’administrateur.

Dans CA et facturation, le bouton Facturation ouvre le relevé mensuel administrateur. Les trois sélections pilotent le détail et le PDF Aléo Conseils. Le mois de production correspond aux signatures de deux mois plus tôt. Le bouton Créer une facture conserve le parcours de saisie existant. Aucun changement de schéma. Voir la [recette locale](FACTURATION_RECETTE.md).

## 22 décembre 2026 · Synergy Accise · phase 8 locale

La [recette technique](ACCISE_RECETTE.md) documente 226 tests Python et 8 JavaScript réussis, les mesures locales, le contrôle des droits et la restauration du schéma de test. Aucune migration supplémentaire. Les tests de non-régression incluent les échecs simulés de stockage et de base.

- Ajout de tests/test_accise_acceptance.py et extension de tests/test_accise_operations.py. Le commit 82b51b4 regroupe les corrections et tests de cette phase.
- Dans accise/operations.py, accise/forms.py et accise/tax.py, regroupement des requêtes qui se répétaient par dossier et partage des contrôles de validité.
- Dans accise/__init__.py, finance.py, templates/base.html, templates/accise/form.html et templates/accise/home.html, réduction des données dans les URL, retrait des dépendances distantes des pages privées et renforcement des en-têtes. Bandeau tablette réduit dans static/accise.css.
- Création de ACCISE_RECETTE.md et mise à jour des cinq guides, du registre réglementaire, de la feuille de route et du journal. Les règles existantes dans AGENTS.md sont conservées.
- Restent à obtenir les validations humaines, la décision Finance, la revue RGPD et les contrôles de capacité et de restauration de la cible. Aucun déploiement.

## 21 décembre 2026 · Synergy Accise · phase 7 locale

Depuis la fiche admin, « Suivi, rapports et honoraires » regroupe les rapports PDF client et technique, les états Excel, les courriers modifiables et le ZIP indexé. Ajout du suivi des échanges et dépôts, des relances, des remboursements partiels avec corrections, des projections par compteur et année et du suivi des honoraires. Le tableau de bord filtre les étapes, échéances de suivi et montants.

- Nouveaux fichiers dans accise/ pour operations.py et reports.py, vue templates/accise/operations.html, migration accise_operations.sql et tests/test_accise_operations.py. Adaptations de accise/__init__.py, migrate_accise.py, finance.py, finance_exports.py, templates/accise/detail.html, templates/accise/home.html et tests/test_accise_cerfa.py. Mise à jour des cinq guides, du registre de validation et de la feuille de route.
- Sauvegarde vérifiée mini-crm-local-20261221-085917-816210.zip avant migration. Vingt tables Accise et zéro opération de suivi après installation locale. Aucun changement de règle, formulaire, commission ou revenu existant.
- 221 tests réussis, aucun ignoré. Recette sur données synthétiques en schémas isolés, refus des accès directs, contrôle des versions, des PDF, des cellules Excel et du ZIP, vérification des CERFA et de leur suspension. Contrôle visuel du PDF client fictif. Correction de la lecture des résultats sans liste d’alertes. Tests des brouillons, de l’émission, des règlements, des avoirs et du blocage après changement de base de calcul.
- Les tables Finance étaient absentes du CRM local lors du contrôle. Le calcul des honoraires est indépendant de Finance. La migration Finance implique une reprise des commissions et nécessite une décision distincte. Aucune facture réelle émise.
- Prochaine étape en phase 8 après accord, recette métier et réglementaire indépendante, contrôle de sécurité, charge et restauration. Aucun envoi, appel payant, déploiement ou fusion.

## 17 décembre 2026 · Synergy Accise · phase 6 locale

Assistant de dossier, questions locales sur les contrôles et les études, projets de courriers, analyse facultative d’extraits et suivi des coûts. Aucune activation, requête réelle au fournisseur, dépense ou mise en production.

- Création de accise/ai_provider.py, accise/ai_routes.py, accise/assistant.py, accise_ai.sql, templates/accise/assistant.html, templates/accise/ai_settings.html et tests/test_accise_ai.py.
- Modification de accise/__init__.py, accise/controls.py, migrate_accise.py, static/accise.css et des vues detail.html, document.html, home.html et layout.html dans templates/accise. Mise à jour des cinq guides ACCISE, de la feuille de route, du registre de validation et du journal.
- Sauvegarde vérifiée mini-crm-local-20261217-142914-674917.zip puis ajout de accise_ia_parametres, accise_couts_api et accise_assistant. Contrôle en lecture seule après installation de 19 tables, aucun paramétrage actif, aucun échange, aucune consommation.
- 216 tests réussis, aucun ignoré, dont 12 nouveaux tests avec PostgreSQL isolé et transport API simulé. Accès directs, rôle en base, CSRF, masquage, contenu non justifié, confirmation altérée, changement de source, indisponibilité, cache, coûts et plafond entre l’aperçu et l’envoi contrôlés. Les indisponibilités de stockage et de base simulées par les tests du CRM sont attendues.
- Le dialogue local reconnaît des thèmes. Le service distant peut seulement proposer des étiquettes et sélectionner des extraits existants. La qualité sur données réelles, les tarifs, le traitement des données et la disponibilité du modèle restent à vérifier avant toute autorisation. La phase 7 concerne l’exploitation commerciale.

## 17 décembre 2026 · Synergy Accise · phase 5 locale

Bibliothèque des formulaires 2026, préremplissage des champs interactifs, contrôle et aperçu par page, conservation des corrections, validation avant téléchargement, ZIP des documents sélectionnés et fiche de télédéclaration. Aucun dépôt, aucun formulaire activé.

- Création de accise/cerfa_pdf.py, accise/declarations.py, accise/forms.py, accise/cerfa/ATT-2026.json, accise/cerfa/ERA-2026.json, accise/cerfa/TIC-2026.json, accise/cerfa/VA-2026.json, accise_cerfa.sql, import_accise_cerfa.py, templates/accise/forms.html, templates/accise/library.html et tests/test_accise_cerfa.py.
- Modification de accise/__init__.py, accise/extract.py, migrate_accise.py, requirements.txt, templates/accise/detail.html et templates/accise/layout.html. Mise à jour des cinq guides ACCISE, de la feuille de route, du registre de validation et du journal.
- Sauvegarde vérifiée mini-crm-local-20261217-141835-969731.zip puis installation locale de accise_modeles, accise_revisions_modeles et accise_declarations. Seize tables, quatre originaux relus et contrôlés, zéro règle et zéro décision de validation en base locale.
- 204 tests réussis sans omission sur données fictives, dont cinq nouveaux tests CERFA. Vérification des correspondances et des empreintes sur les quatre PDF officiels, contrôle des droits directs et des versions périmées, cas de deux compteurs, aperçu PNG, ZIP et relecture des valeurs. Compilation Python et pip check réussis.
- Corrections en recette des coches invisibles avec certaines polices, du rendu des champs interactifs dans l’aperçu, du contrôle de version et de la cohérence des soldes par ligne. Le lecteur de l’utilisateur final et les dossiers réels restent à qualifier. Les limites de périmètre sont détaillées dans ACCISE_USER_GUIDE.md. Étape suivante prévue au cahier des charges, IA facultative, sans activation à ce stade.

## 17 décembre 2026 · Synergy Accise · phase 4 locale

Ajout du référentiel versionné, des études par exercice, de la comparaison des tranches documentées, des simulations, du calcul des délais et des alertes à 90, 60, 30, 15 et 7 jours. Les calculs utilisent Decimal et sont limités aux méthodes documentées dans le guide.

- Création de accise/fiscal.py, accise/tax.py, accise_fiscal.sql, templates/accise/registry.html, templates/accise/tax.html et tests/test_accise_fiscal.py.
- Modification de accise/__init__.py, migrate_accise.py et des vues detail.html, home.html et layout.html dans templates/accise.
- Mise à jour de ACCISE_ARCHITECTURE.md, ACCISE_DATABASE.md, ACCISE_DEPLOYMENT.md, ACCISE_SECURITY.md, ACCISE_USER_GUIDE.md, REGULATORY_VALIDATION.md, ROADMAP_ACCISE.md et CHANGELOG.md.
- Sauvegarde vérifiée mini-crm-local-20261217-090114-461256.zip. Migration locale additive de accise_regles et accise_etudes. Treize tables et zéro règle enregistrée après installation.
- 199 tests réussis, aucun ignoré, dont 12 tests fiscaux avec données fictives. Contrôles de droits et CSRF, versionnement, saisie, seuils, délais, expiration, simulations, invalidation et part supportée. Correction en recette d’une balise Jinja et d’un identifiant de test réutilisé. Les erreurs simulées des tests CRM sont attendues.
- Validation indépendante des sources, méthodes, montants et dossiers réels en attente. Aucun calcul ZNI, dépôt, formulaire ou déploiement. La phase 5 prévue concerne les formulaires et leurs notices après validation.

## 17 décembre 2026 · Synergy Accise · phase 3 locale

L’écran « Contrôle énergie et comptabilité » propose des champs à partir des lectures de phase 2. Il rapproche les pages des factures et des liasses, conserve les validations et corrections, distingue les consommations mesurées des estimations et signale les intervalles non justifiés. La consultation se filtre par compteur ou site.

### Fichiers et installation

- Création de accise/analysis.py, accise/controls.py, accise/reconcile.py, accise_controls.sql, static/accise_review.js, templates/accise/controls.html, templates/accise/review.html et tests/test_accise_controls.py.
- Modification de accise/__init__.py, accise/documents.py, accise/extract.py, accise/jobs.py, migrate_accise.py, static/accise.css, templates/accise/detail.html, templates/accise/document.html et templates/accise/documents.html.
- Mise à jour de ACCISE_ARCHITECTURE.md, ACCISE_DATABASE.md, ACCISE_DEPLOYMENT.md, ACCISE_SECURITY.md, ACCISE_USER_GUIDE.md, REGULATORY_VALIDATION.md, ROADMAP_ACCISE.md et CHANGELOG.md.
- Sauvegarde locale vérifiée mini-crm-local-20261217-084824-977671.zip puis migration additive de accise_controles. Onze tables vérifiées. Aucune installation distante.

### Recette et décisions

- 187 tests réussis, aucun ignoré, dont 10 nouveaux tests de phase 3. Données fictives et schémas PostgreSQL isolés. Vérifications des droits persistants, du jeton CSRF, des liens, des unités, des codes comptables, de la lecture OCR, des cumuls, des corrections, des conflits et du retrait. Compilation Python et syntaxe JavaScript vérifiées.
- Corrections en recette du repérage de la case 242 et de la confusion possible entre 2052 kWh et une référence de liasse. Les montants sur plusieurs colonnes nécessitent un contrôle manuel. Un relevé sans facture ne clôt pas la recherche de justificatifs.
- Les noms de fournisseurs ont été testés sur des exemples synthétiques. Les présentations réelles, les dossiers autorisés et l’ergonomie sur tablette restent à vérifier. Les ventilations au jour sont estimatives. Les avoirs et régularisations demeurent hors cumuls en attendant rapprochement. Aucun calcul de valeur ajoutée fiscale ni activation de règle. Prochaine phase prévue pour le référentiel réglementaire et le moteur fiscal après validation.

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
