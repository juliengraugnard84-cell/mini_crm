# Sécurité de Synergy Accise

## Phase 8 · contrôle local

Les 33 couples route et méthode GET ou POST du module ont été testés avec un commercial et une session admin contredite par le rôle en base. Les routes POST sont aussi testées sans jeton CSRF. Les vues Accise et les factures privées excluent la messagerie, les scripts de doublons et les dépendances CDN. La politique de sécurité limite les ressources à l’origine du CRM, avec une exception pour les styles intégrés et les images de données. Elle interdit les cadres parents et les formulaires vers un autre domaine.

Les formulaires de recherche envoient les noms, identifiants et filtres en POST. Les anciennes URL GET restent compatibles. Avant déploiement, masquer les paramètres des URL, notamment les jetons temporaires, et exclure les corps de requête des journaux du proxy et des outils de supervision. Vérifier en environnement autorisé la révocation des sessions, les cookies, TLS, les sauvegardes et les droits sur les pièces.

## Exports et honoraires · phase 7

La route de suivi et les exports POST passent par le contrôle administrateur en base et le jeton CSRF. Les téléchargements exigent un visa explicite. Les noms d’archive sont générés côté serveur. Les originaux sélectionnés sont vérifiés par dossier, état et empreinte. Plafond de contenu du ZIP de 64 Mio. Les textes Excel sont des cellules de texte, jamais des formules.

Les factures identifiées par accise_private et leurs avoirs sont exclus de la liste commerciale. L’accès direct exige le module actif et le rôle admin en base. Les coordonnées de facturation et montants sont repris dans le circuit Finance et son audit admin. Ne saisir aucune donnée fiscale dans le libellé public ou les références de règlement. Aucun ajout aux synchronisations commerciales.

Les exports ne sont pas chiffrés. Conserver les fichiers dans un emplacement protégé. Ne jamais adresser le classeur interne ou le ZIP complet à un tiers.

## Assistant · phase 6

Les paramètres, questions et lectures passent par la vérification administrateur en base et les protections CSRF existantes. La clé OPENAI_API_KEY n’est ni enregistrée dans le CRM ni rendue au navigateur. Les entrées, extraits, messages du fournisseur et réponses ne doivent jamais être copiés dans les journaux applicatifs ou les outils commerciaux. Les échanges et indices conservés en base restent des données confidentielles. Inclure ces données et leurs sauvegardes dans la politique de conservation et d’accès.

Le masquage de motifs et de champs connus est imparfait. Avant confirmation, relire la totalité de l’extrait, notamment les noms, secrets, références et numéros. Si nécessaire, réduire la sélection ou utiliser la voie locale. Vérifier la base juridique du traitement, les conditions contractuelles et la conservation par le fournisseur avant activation. Le réglage store=false ne prouve pas une absence de conservation chez le fournisseur. Les résultats restent des propositions sans aucun droit d’écriture dans les pièces, règles, études, formulaires ou communications.

## Formulaires · phase 5

La bibliothèque accepte uniquement des PDF vierges officiels. Vérifier la provenance avant toute ouverture. Un ajout manuel dont l’empreinte est inconnue reste en quarantaine fonctionnelle. Une URL saisie ne prouve pas l’authenticité. Une carte testée correspondant exactement au fichier et une validation explicite sont nécessaires. Le logiciel n’exécute pas les scripts PDF intégrés. Les lecteurs locaux peuvent recalculer des champs à l’ouverture. Vérifier les résultats sur le lecteur cible. Les aperçus de brouillon sont réservés aux administrateurs et l’export est interdit avant validation. Les fichiers restent sensibles et modifiables après téléchargement. Aucun automatisme de signature, de connexion ou de dépôt.

## Études et référentiel · phase 4

Les écrans fiscaux dépendent du même contrôle en base et de la protection CSRF. Les écritures sont transactionnelles et les versions concurrentes refusées. Aucune règle utilisable par défaut. Les URL sont limitées à des domaines officiels HTTPS. Le serveur ne récupère aucun document distant. L’administrateur doit contrôler le contenu, dater et conserver les preuves dans un emplacement protégé et vérifier leur empreinte. Le logiciel vérifie le format de cette empreinte, sans consulter l’archive. La validation humaine peut être enregistrée par le même compte administrateur. Elle ne constitue pas un contrôle indépendant automatique. Les données fiscales et simulations sont exclues des flux commerciaux.

## Vérification des sources · phase 3

Les deux routes de contrôle héritent de la vérification administrateur en base. Les pièces, pages, compteurs et exercices sont vérifiés dans le dossier. Les aperçus passent par la route signée de l’original, qui rend des PNG dans le processus de lecture isolé. Pas de lecteur PDF externe. Les versions sont conservées dans le schéma métier et soumises aux mêmes restrictions que les originaux. Les liens ne contiennent aucun montant ou texte extrait. Ne pas exporter les données de contrôle vers les outils commerciaux.

Le Blueprint refuse les sessions absentes et commerciales (403), revérifie le rôle persistant et masque le menu hors habilitation. Désactivé, il répond 404. Le CRM peut renvoyer les sessions révoquées à la connexion avant la route. Le secret Flask de développement bloque le module hors tests. Ne jamais utiliser un secret par défaut en exploitation.

Les écritures imposent un jeton CSRF, des paramètres SQL liés, des colonnes et sections autorisées, une validation du dossier parent et un journal transactionnel. Les réponses du module demandent au navigateur de ne rien conserver en cache ou transmettre comme référent. Le journal contient des informations sensibles au même titre que les dossiers.

## Pièces et extractions · phase 2

Les originaux sont stockés sous des identifiants opaques. Le préfixe accise/ est réservé au module et exclu des routes génériques et compteurs commerciaux. Le téléchargement passe par le CRM avec contrôle administrateur et jeton signé de cinq minutes lié à l’utilisateur, au dossier, à la pièce et à sa révision. Masquer les paramètres de requête dans les journaux d’accès, notamment le jeton. Ne jamais journaliser les pièces ou leur texte.

Les contrôles de format et de taille limitent les archives hostiles. L’extraction dans un processus distinct ne constitue pas un antivirus. Le retrait conserve le fichier et son historique. Protéger les originaux, le texte extrait, les sauvegardes et le journal métier. Aucun appel IA. La recette locale emploie des pièces fictives et un stockage S3 simulé pour le test distant.

Avant exploitation, vérifier les droits et le blocage de l’accès public S3, le chiffrement, la restauration conjointe, les durées de conservation et la procédure de purge. Auditer également les secrets, cookies, scripts externes, journaux et la conformité RGPD. Ces contrôles ne constituent pas une certification.
