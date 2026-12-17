# Sécurité de Synergy Accise

Le Blueprint refuse les sessions absentes et commerciales (403), revérifie le rôle persistant et masque le menu hors habilitation. Désactivé, il répond 404. Le CRM peut renvoyer les sessions révoquées à la connexion avant la route. Le secret Flask de développement bloque le module hors tests. Ne jamais utiliser un secret par défaut en exploitation.

Les écritures imposent un jeton CSRF, des paramètres SQL liés, des colonnes et sections autorisées, une validation du dossier parent et un journal transactionnel. Les réponses du module demandent au navigateur de ne rien conserver en cache ou transmettre comme référent. Le journal contient des informations sensibles au même titre que les dossiers.

## Pièces et extractions · phase 2

Les originaux sont stockés sous des identifiants opaques. Le préfixe accise/ est réservé au module et exclu des routes génériques et compteurs commerciaux. Le téléchargement passe par le CRM avec contrôle administrateur et jeton signé de cinq minutes lié à l’utilisateur, au dossier, à la pièce et à sa révision. Masquer les paramètres de requête dans les journaux d’accès, notamment le jeton. Ne jamais journaliser les pièces ou leur texte.

Les contrôles de format et de taille limitent les archives hostiles. L’extraction dans un processus distinct ne constitue pas un antivirus. Le retrait conserve le fichier et son historique. Protéger les originaux, le texte extrait, les sauvegardes et le journal métier. Aucun appel IA. La recette locale emploie des pièces fictives et un stockage S3 simulé pour le test distant.

Avant exploitation, vérifier les droits et le blocage de l’accès public S3, le chiffrement, la restauration conjointe, les durées de conservation et la procédure de purge. Auditer également les secrets, cookies, scripts externes, journaux et la conformité RGPD. Ces contrôles ne constituent pas une certification.
