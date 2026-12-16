# Sécurité de Synergy Accise

Le Blueprint refuse les sessions absentes et commerciales (403), revérifie le rôle persistant et masque le menu hors habilitation. Désactivé, il répond 404. Le CRM peut renvoyer les sessions révoquées à la connexion avant la route. Le secret Flask de développement bloque le module hors tests. Ne jamais utiliser un secret par défaut en exploitation.

Les écritures imposent un jeton CSRF, des paramètres SQL liés, des colonnes et sections autorisées, une validation du dossier parent et un journal transactionnel. Les réponses du module demandent au navigateur de ne rien conserver en cache ou transmettre comme référent. Le journal contient des informations sensibles au même titre que les dossiers.

Aucun import de pièces, lien S3, appel IA ou export fiscal en phase 1. Les sauvegardes locales contiennent les données fiscales. Restreindre l’accès aux archives et aux journaux du serveur, notamment les paramètres de recherche. Définir chiffrement, durées de conservation, purge et contrôle des accès avant les données réelles.

Avant le stockage documentaire, isoler le préfixe accise/ des routes génériques, compteurs S3, flux commerciaux et synchronisations. Tester accès indirects, chemins, liens temporaires et archives hostiles. Avant toute exploitation, auditer également les secrets, les sauvegardes, les cookies, les scripts externes et la conformité RGPD. Ces contrôles ne constituent pas une certification.
