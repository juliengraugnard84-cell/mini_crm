# Installation et retour arrière

## Phase 8 · décision suspendue

Aucune migration supplémentaire. Pour reproduire la recette, utiliser la base locale de test en boucle locale et les dépendances de développement. Exécuter `python -m unittest discover -s tests` puis `node --test tests/test_cotation_form.js tests/test_revenue_preview.js`. Vérifier qu’aucun test PostgreSQL ou CERFA n’est ignoré. La recette de restauration utilise les utilitaires PostgreSQL locaux.

Avant déploiement, obtenir les visas du [procès-verbal](ACCISE_RECETTE.md) et une autorisation explicite. Sauvegarder la base et les pièces de façon cohérente, tester leur restauration sur une cible isolée autorisée, vérifier les empreintes des originaux et mesurer les délais. En cas d’incident suspendre Accise, bloquer les accès Finance concernés, conserver les écritures et revenir à une version compatible avec les contrôles de confidentialité. Ne jamais écraser une base active pour tester une restauration.

## Passage à la phase 7

Après recette isolée, exécuter `venv\Scripts\python.exe migrate_accise.py --local`. La sauvegarde et le contrôle de lisibilité précèdent la migration. Vérifier les vingt tables Accise et la disponibilité du module Finance. Redémarrer le serveur local. ReportLab et openpyxl sont déjà des dépendances du CRM.

En cas d’incident, suspendre les accès via ACCISE_ENABLED et conserver les écritures. Avant tout retour à une version antérieure, bloquer également l’accès aux factures privées. Ces versions ignorent le contrôle accise_private. Aucune suppression ni restauration automatique.

## Passage à la phase 6

Après recette isolée, lancer `venv\Scripts\python.exe migrate_accise.py --local`. Vérifier la sauvegarde, les dix-neuf tables, l’absence d’activation et le registre de coûts vide à la première installation. Relancer le CRM local. La bibliothèque requests est déjà une dépendance du CRM. L’assistant local fonctionne sans configuration.

Pour une activation ultérieure expressément autorisée, configurer uniquement côté serveur les variables suivantes.

| Variable | Rôle |
|---|---|
| ACCISE_AI_ENABLED | Autorisation du serveur. Désactivée par défaut. |
| OPENAI_API_KEY | Secret fourni par le serveur. Ne jamais le saisir dans un dossier ou le versionner. |
| ACCISE_AI_MODELS | Identifiants autorisés séparés par des virgules. Sans liste, OPENAI_MODEL sert de modèle unique. Vérifier la compatibilité avec Responses et les schémas stricts. |
| ACCISE_MONTHLY_BUDGET | Limite serveur en USD par mois civil de Paris. Zéro par défaut. |

L’administrateur doit encore choisir le modèle, confirmer les tarifs maximaux et autoriser les appels dans « IA et coûts ». Le plafond effectif est le plus faible des deux budgets. Les tarifs saisis doivent être revus lors des changements de modèle ou de prix. Ce suivi estimatif ne couvre pas les autres applications utilisant la même clé. Rapprocher les appels incertains avec la facture du fournisseur. Les désactiver dans le CRM ou côté serveur empêche les nouveaux appels, sans annuler les demandes déjà engagées. Conserver les tables lors d’un retour arrière.

## Passage à la phase 5

Mettre à jour les dépendances, dont pypdf. Exécuter les tests isolés avec les quatre PDF vierges dans instance/local_crm/qa. Utiliser les noms officiels répertoriés dans accise/cerfa. Exécuter `venv\Scripts\python.exe migrate_accise.py --local` après recette, vérifier les seize tables, puis `venv\Scripts\python.exe import_accise_cerfa.py --local`. La commande utilise les copies locales si disponibles, sinon télécharge les originaux épinglés depuis la DGFiP. Aucun modèle n’est activé. Redémarrer le lanceur local.

À chaque rappel de revue, lancer `venv\Scripts\python.exe import_accise_cerfa.py --local --check`. Cette commande volontaire vérifie la première publication PDF de chaque page officielle et conserve toute nouvelle empreinte sous son nom SHA-256 dans le dossier de recette. En cas de changement, contrôler la source, ajouter le millésime dans la bibliothèque, comparer champs et notices, développer une nouvelle carte et tester avant revue. Aucune tâche réseau planifiée. Conserver les anciennes cartes et les tables lors d’un retour arrière.

## Passage à la phase 4

Après la recette isolée, lancer `venv\Scripts\python.exe migrate_accise.py --local`. Vérifier la sauvegarde, les treize tables et l’absence de règles actives à la première installation. Relancer le CRM local. Aucune dépendance ou infrastructure supplémentaire. Un retour à la version précédente conserve les tables. Ne transférer ni règles ni études de test en exploitation.

## Passage à la phase 3

Après les tests isolés, exécuter `venv\Scripts\python.exe migrate_accise.py --local` sur le poste local. Le script sauvegarde et vérifie avant la migration additive. Contrôler la présence de la onzième table accise_controles puis relancer le CRM local. Aucune nouvelle dépendance. Pour un retour applicatif, conserver la table et l’historique. Aucune migration distante sans autorisation.

## Local uniquement

1. Vérifier la branche feature/module-accise, la configuration PostgreSQL du CRM local et les outils pg_dump et pg_restore. Le CRM local doit déjà avoir été initialisé.
2. Exécuter python migrate_accise.py --local. Ce script cible uniquement 127.0.0.1. Il sauvegarde la base et les pièces dans instance/local_crm/backups, contrôle le ZIP et le catalogue PostgreSQL avant de créer les tables. Une erreur interrompt le processus.
3. Relancer le CRM local via le raccourci habituel ou python local_crm.py. Le lanceur local détecte la table après installation si ACCISE_ENABLED est absent. Se connecter avec le compte administrateur local.
4. Utiliser exclusivement des dossiers de démonstration. La synchronisation commerciale ne transfère pas les dossiers fiscaux.

Pour désactiver dans PowerShell, définir $env:ACCISE_ENABLED='false' puis relancer le serveur depuis cette session. Les données restent en place. Ne pas restaurer une base entière pour une simple désactivation.

## Recette et production

Les tests de tests/test_accise.py créent un schéma temporaire au nom aléatoire sur le PostgreSQL local puis le retirent. Démarrer PostgreSQL local avant python -m unittest discover -s tests et vérifier que les tests PostgreSQL ne sont pas ignorés.

Aucun déploiement autorisé. L’application Gunicorn reste désactivée par défaut. Ne pas utiliser le script local pour Render. Avant une éventuelle production, vérifier les ressources et les secrets, préparer une sauvegarde restaurable, tester la restauration sur environnement isolé et faire approuver la migration SQL et sa fenêtre. Exécuter alors le SQL dans une transaction avec délai de verrouillage court, vérifier les sept tables et les droits, activer ACCISE_ENABLED uniquement après validation explicite.

En cas d’incident, désactiver le module, redémarrer puis revenir à la version applicative précédente si nécessaire. Conserver les tables et isoler les écritures postérieures à la sauvegarde. Toute restauration de production demande une décision distincte. Ne pas fusionner automatiquement la branche.

## Passage à la phase 2

Appliquer la mise à jour des dépendances du CRM dans son environnement virtuel avec `venv\Scripts\python.exe -m pip install -r requirements.txt`. Puis relancer `python migrate_accise.py --local` et vérifier la présence de dix tables, dont accise_jobs, avant de redémarrer le lanceur local.

Le lecteur utilise PDFium, Pillow, openpyxl avec defusedxml, xlrd et le module csv. Pour les scans, il appelle Tesseract avec le modèle fra. Le poste de recette utilise le binaire Windows déjà installé et le fichier instance/local_crm/ocr/fra.traineddata obtenu depuis le dépôt officiel tesseract-ocr/tessdata_fast. Si le modèle local est absent, le lecteur utilise le modèle fourni dans accise/ocr/fra.traineddata. La variable ACCISE_TESSDATA reste prioritaire. Empreinte SHA-256 vérifiée sur le téléchargement local : ced037562e8c80c13122dece28dd477d399af80911a28791a66a63ac1e3445ca.

Variables facultatives : ACCISE_TESSERACT pour le chemin de l’exécutable, ACCISE_TESSDATA pour le dossier du modèle et ACCISE_OCR_ENABLED pour l’activation. L’OCR est actif par défaut en local et sur l’hôte Render explicitement reconnu par accise/jobs.py, inactif par défaut ailleurs. Le mode distant reste à qualifier. Avant tout déploiement, vérifier les ressources, les durées, le modèle français, les limites d’envoi, la protection du bucket et la restauration conjointe de PostgreSQL et des objets. Aucun service supplémentaire requis pour la recette locale.
