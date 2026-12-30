# Synergy Accise · suivi des fonctionnalités

## 1. Audit et fondations

- [x] Architecture, plan validé, branche dédiée et Blueprint Flask.
- [x] Autorisations administrateur, sessions, CSRF, menu conditionnel.
- [x] Migration PostgreSQL additive, sauvegarde locale et désactivation.
- [x] Recherche CRM, saisie autonome, rattachements, détection de doublons et historique.
- [x] Établissements, compteurs, consommation annuelle saisie, contrats et exercices décalés.
- [x] Indicateurs administratifs, filtres, graphiques et alertes sur dates documentées.
- [x] Tests sur PostgreSQL isolé et ouverture des pages avec le compte local.
- [ ] Confirmer l’offre et les métriques Render avant les traitements lourds.
- [ ] Recette visuelle avec l’administrateur sur ordinateur et tablette.
- [ ] Recherche facultative par service public externe et reprise assistée des données de cotation.

## 2. Documents

- [x] Dépôt multiple, ZIP borné et contrôlé, contrôle des types et des doublons.
- [x] Originaux et versions en local, classement, reclassement, accès temporaires et retrait motivé.
- [x] Lecture PDF, OCR français, tableurs et CSV, file PostgreSQL, reprise et progression.
- [x] Essai local de 120 pièces avec extraction simulée et contrôle du verrou de traitement.
- [x] Contrôle du lot avant envoi, relance groupée des échecs actifs, seconde tentative OCR sur texte dispersé, aperçu des photos orienté et signalement des pages sans texte.
- [ ] Vérifier sur environnement autorisé le stockage S3 privé, les sauvegardes et la restauration des pièces.
- [ ] Mesurer la charge réelle de lots scannés sur Render avant toute décision de déploiement.

## 3. Énergie et comptabilité

- [x] Propositions sur factures, avoirs, estimations et taxes électriques avec page, ligne et texte source.
- [x] Consolidation par périmètre, changements de fournisseur, écarts, périodes manquantes et corrections motivées.
- [x] Saisie et rapprochement des liasses 2050 et 2033, contrôles et validation humaine versionnée.
- [ ] Recette sur les maquettes réelles des fournisseurs et liasses autorisées, dont factures multisites et colonnes N/N-1.
- [ ] Rapprochement fiscal des avoirs et régularisations, définition des périmètres et ventilation réglementaire après validation en phase 4.

## 4. Fiscalité

- [x] Référentiel daté et versionné, sources officielles et circuit de validation explicite.
- [x] Valeur ajoutée, ratios, comparaison des tranches, simulations et solde hors ZNI pour le modèle documenté.
- [x] Échéances à fin d’année paramétrables, exceptions manuelles, alertes et invalidation après correction.
- [ ] Recette juridique et comptable indépendante des tarifs, régimes et délais par période. Aucune règle livrée active.
- [ ] Compléter les périodes historiques et les régimes particuliers. Qualifier séparément la ZNI, les autres méthodes, les périmètres infra-entreprise et les exceptions.

## 5. Formulaires

- [x] Bibliothèque locale versionnée des quatre PDF 2026, notices intégrées, inventaires et correspondances liées aux empreintes.
- [x] Brouillons interactifs, contrôle des sources, aperçu, validation humaine, export ZIP et fiche de télédéclaration.
- [x] Rappel de revue à 30 jours et commande de comparaison des publications DGFiP sans activation.
- [ ] Recette métier indépendante des régimes, des millésimes, de la ZNI et des logiciels de lecture PDF avant usage réel.
- [ ] Étendre après validation aux affectations partielles, aux changements de régime sur un compteur et aux autres millésimes.

## 6. IA facultative

- [x] Activation explicite, schémas de réponse, minimisation, cache, coûts, plafonds et fonctionnement hors API.
- [x] Assistant local par dossier, anomalies, suggestions de lecture, synthèses et projets de courrier sous contrôle humain.
- [ ] Avant tout appel réel, vérifier le cadre de traitement, les autorisations, les modèles et les tarifs. Recette réseau sur données synthétiques uniquement après autorisation de la dépense.

## 7. Exploitation

- [x] Rapports client et interne, exports Excel, courriers, mandat, dossier ZIP et index.
- [x] Suivi de transmission, remboursements partiels, relances et optimisation future.
- [x] Honoraires contractuels sans taux par défaut, facturation, paiements et rentabilité.
- [x] Indicateurs financiers et filtres de montants sur sources validées.
- [ ] Recette métier des courriers, du profil émetteur et des conditions contractuelles avant usage réel.

## 8. Recette et déploiement

- [x] Recette locale sur données fictives, non-régression CRM, accès directs et sécurité des pages.
- [x] Mesure sur 500 dossiers, restauration PostgreSQL isolée, retour arrière transactionnel et réapplication des migrations.
- [x] Vérification documentaire des quatre références CERFA et contrôle visuel local à 820 et 1 440 px.
- [ ] Recette utilisateur autorisée et validation fiscale indépendante selon [le procès-verbal](ACCISE_RECETTE.md).
- [ ] Revue RGPD, audit de l’environnement cible, concurrence, charge OCR et restauration conjointe des pièces et données.
- [ ] Décider séparément de la reprise des commissions dans Finance et vérifier le profil émetteur.
- [ ] Décision explicite avant fusion et mise en production.

## Contrôle de séparation avec Finance · 28 décembre 2026

- [x] 30 décembre 2026 · Exonération des commissions admin sur les dossiers personnels admin et Julien dans le CRM commercial. Aucune modification des honoraires fiscaux.

- [x] 30 décembre 2026 · La colonne Signature du PDF CA utilise uniquement la date du revenu commercial.

- [x] [Relevé de facturation des commerciaux](FACTURATION_RECETTE.md) limité aux commissions clients de Finance. Aucune reprise de données Accise.
- [x] PDF Aléo Conseils, échéances au 1er et récapitulatif d’équipe avec la part admin de Finance, sans exposition dans les relevés individuels.
