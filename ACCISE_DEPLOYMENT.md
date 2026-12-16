# Installation et retour arrière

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
