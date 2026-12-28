# Synergy Accise · guide de prise en main

## Vérification avant usage

Ouvrir « CSPE / Accise électricité » avec le compte administrateur. Sur tablette, déplier « Menu de navigation ». Vérifier le client et le SIREN, puis suivre le [parcours de recette](ACCISE_RECETTE.md). Un tiret indique une valeur indisponible. Une estimation de zéro correspond à un résultat chiffré. En cas d’écart, consigner le point de contrôle et demander une revue avant toute transmission.

## Suivi, rapports et honoraires

1. Ouvrir un dossier puis « Suivi, rapports et honoraires ». Le statut général reste sur la fiche. L’étape de suivi décrit le dernier échange consigné. Renseigner une date de relance ou de revue pour retrouver le dossier avec le filtre « Relances ou revues à faire ». Les rappels restent dans le tableau de bord.
2. Noter le total demandé, la référence et la date du dépôt. Pour « Dossier transmis », sélectionner le justificatif ou confirmer personnellement le dépôt. Consigner chaque remboursement avec une référence distincte. Pour rectifier un versement, reprendre sa référence et cocher la correction. Saisir zéro pour neutraliser un versement erroné.
3. Pour chaque compteur, renseigner l’année, les MWh, les deux tarifs en €/MWh, la source des hypothèses et la date de revue. Les projections ne valent pas accord du fournisseur.
4. Adapter les textes de courrier au dossier. Remplacer les crochets. Vérifier les pièces et les modèles CERFA avant de valider le téléchargement. Le PDF client exclut les notes internes. L’index du ZIP aide à séparer les éléments à transmettre de ceux à conserver. Les signatures et envois restent manuels.
5. Pour les honoraires, saisir les conditions signées, les montants acquis et la TVA applicable. Vérifier le profil émetteur dans Finance. Le pourcentage porte sur les sommes obtenues ou les économies réalisées documentées. Le forfait doit être confirmé acquis. Les frais API en USD nécessitent un taux de conversion pour calculer la marge.
6. Préparer le brouillon puis ouvrir la facture depuis le suivi pour l’émettre, saisir un règlement ou créer un avoir. La marge estimée correspond aux honoraires acquis HT diminués des coûts déclarés et des coûts API convertis. Les encaissements et leur solde sont TTC. Un solde négatif nécessite un rapprochement.

## Assistant du dossier

1. Depuis le dossier, choisir « Assistant du dossier ». Les questions proposées et la saisie libre fonctionnent localement, même hors connexion. Demander les factures manquantes, une explication de la VA, une échéance, une synthèse ou un projet de courrier. La lecture repose sur les thèmes reconnus et les contrôles du CRM. Reposer la question si les sources ont changé.
2. Pour une pièce complexe, partir de « Examiner un extrait avec l’assistant ». Choisir une page et une plage de 1 à 40 lignes, limitée à 3 500 caractères. Vérifier d’abord la lecture locale. La préparation n’envoie rien. Les autres tâches utilisent la description d’activité ou les points à contrôler du dossier.
3. Si l’API a été autorisée, vérifier le masquage, les données affichées, le modèle et la provision. Ne jamais confirmer un extrait contenant des informations non autorisées. Seule la confirmation individuelle déclenche une requête. Si un résultat existe pour cette même lecture, il est réutilisé gratuitement.
4. Les propositions nécessitent une comparaison avec les originaux. Les corrections restent à faire dans les écrans de contrôle. Aucun courrier n’est envoyé et aucune proposition ne valide un droit fiscal.
5. « IA et coûts » présente le budget mensuel, les jetons, les coûts estimés et les provisions par dossier et pièce. Une panne ne bloque pas la voie locale. Une provision incertaine reste retenue pour éviter une seconde dépense.

## CERFA et déclarations fiscales

1. Dans « Modèles CERFA », ouvrir le PDF original, lire la notice et vérifier la référence, les dates de clôture couvertes, l’applicabilité à la date d’utilisation, les régimes et les correspondances. Chaque décision demande un motif. Le rappel à 30 jours est un choix de suivi interne.
2. Dans un dossier, ouvrir « CERFA et déclarations fiscales ». Sélectionner une étude confirmée et toujours valable. Les simulations sont exclues. Si aucune règle ou aucun modèle n’est approuvé, la préparation reste bloquée.
3. Sélectionner les seuls documents utiles. Le 3310-TIC se prépare par SIREN et période. Au-delà des deux cadres du PDF, choisir la fiche à la place du PDF. L’ERA est établi par compteur. La VA utilise ici le périmètre entreprise. L’attestation suppose un usage et un contrat actuels vérifiés, avec deux exemplaires à préparer pour signature.
4. Vérifier la source du chiffre d’affaires, les motifs officiels et les montants de majoration ZNI sur justificatifs. Un zéro doit être explicite. Renseigner les compléments fournisseur pour l’attestation. Les montants issus de l’étude doivent être corrigés dans leurs sources puis recalculés.
5. Motiver la génération, ouvrir les aperçus et comparer les cases et les soldes aux justificatifs. Corriger si nécessaire dans une nouvelle version. Après validation, télécharger les PDF ou le ZIP des documents sélectionnés. Les pièces brutes ne sont pas incluses. Vérifier les champs recalculés dans le lecteur PDF du destinataire.

Le périmètre testé couvre les régimes pris en charge à affectation intégrale, un régime par compteur, douze lignes maximum par ERA, sans avoir ni remboursement antérieur à retraiter. Les situations incompatibles imposent une revue manuelle. Aucune signature, certification ou télétransmission n’est effectuée.

## Étude fiscale · phase 4

1. Dans le dossier, ouvrir « Étude fiscale » et choisir l’exercice. La simulation libre permet de tester une VA, une consommation, des factures supplémentaires, un seuil et des tarifs hypothétiques. Elle ne conserve rien et ne tient pas compte des délais.
2. Dans « Référentiel », partir d’une fiche vide ou d’un exemple documentaire. Attribuer un code distinct par tranche et période. Renseigner les textes, les conditions, les limites, le mode de calcul et les dates. Pour soumettre à vérification, conserver une copie datée des références et des tests, puis indiquer son emplacement interne et son empreinte SHA-256. Ne valider la version inchangée qu’après revue humaine. Une nouvelle version, y compris un brouillon, suspend la précédente.
3. Revenir au dossier. Vérifier les factures, la couverture de tous les compteurs et les justificatifs. Scinder manuellement les lignes qui franchissent un exercice, une année ou un changement de régime à partir de relevés vérifiables. Ne pas utiliser une répartition estimée pour établir le droit.
4. Pour une étude complète, renseigner les conditions et les postes comptables requis à partir des sources, y compris les zéros justifiés. Pour chaque ligne, sélectionner une règle applicable ou « Hors demande ». Saisir le tarif normal et la part de taxe réellement supportée hors majoration, correspondant aux seuls MWh éligibles. Documenter les corrections, avoirs, remboursements et démarches antérieures. Toute dérogation au délai exige sa propre justification et une confirmation.
5. Enregistrer une simulation ou une étude. Examiner les alertes et la comparaison de tranches. Sans confirmation, le montant récupérable n’est pas validé. La conclusion ne vaut que pour la sélection étudiée. Pour corriger une étude, reprendre l’exercice complet. Ne pas additionner des versions ou des regroupements. Surveiller les échéances sur le tableau de bord Accise. Aucun envoi aux impôts.

## Ouvrir le module

Utiliser le CRM local sur le PC après migration et redémarrage. Se connecter avec le compte administrateur local. Dans Revenus, choisir « CSPE / Accise électricité ». La rubrique commerciale « Dossiers CSPE » reste distincte. Utiliser uniquement des données fictives pendant la recette.

## Créer un dossier

1. Choisir « Nouveau dossier ». Rechercher une raison sociale, un SIREN ou un SIRET parmi les fiches du CRM local. Choisir la bonne fiche dans les résultats, limités à 30. La recherche ne contacte aucun service externe.
2. Pour une entreprise absente du CRM, choisir « Saisir une nouvelle entreprise ». Compléter la raison sociale, la date d’ouverture et les informations connues. Aucune fiche commerciale n’est créée.
3. Vérifier l’adresse et les identifiants. Le SIRET crée un premier établissement. Vérifier son adresse proposée à partir de celle du siège. Un SIREN peut aussi être renseigné sans SIRET.
4. Si un dossier similaire existe, le rechercher dans « Mes dossiers ». Pour un dossier légitimement distinct, cocher la confirmation et saisir le motif.
5. Pour ajouter une autre fiche CRM, ouvrir « Fiches CRM liées » et renseigner son numéro et la justification. Les corrections fiscales ne sont pas recopiées dans le CRM commercial.

## Décrire le périmètre

- Ajouter les établissements après saisie du SIREN. Chaque SIRET comporte 14 chiffres et commence par les 9 chiffres du SIREN.
- Ajouter les compteurs sur le bon site. Conserver les zéros initiaux. La consommation est facultative et exprimée en MWh. Une valeur inconnue reste vide.
- Ajouter les contrats dans l’historique des fournisseurs. Clôturer le précédent avant d’enregistrer son successeur. Pour un changement au 1er juillet, indiquer le 30 juin comme dernière journée du contrat précédent.
- Ajouter les exercices avec les vraies dates d’ouverture et de clôture. Les dates de fin sont incluses. Un exercice décalé peut apparaître dans deux filtres annuels.
- Déplier une ligne pour la corriger. Une justification est requise. En cas de conflit, recharger la dernière version avant de ressaisir la correction.

## Piloter les dossiers

Utiliser « Modifier la fiche » pour mettre à jour le statut et les coordonnées. Une date de suivi exige une source. Les alertes à 90, 60, 30, 15 et 7 jours sont des rappels administratifs. Une échéance passée nécessite une vérification.

Les graphiques comptent les ouvertures de dossiers par mois et année. Les pièces attendues regroupent les statuts en attente de documents et incomplet. Les dossiers clôturés ne déclenchent plus de rappel.

## Documents et analyse

1. Depuis « Documents et analyse », glisser les pièces ou sélectionner des fichiers. L’import démarre automatiquement. Sans JavaScript, utiliser « Importer et analyser ». Le navigateur signale les fichiers vides ou les extensions refusées. Si le serveur refuse une pièce, son rang dans le lot permet de la retrouver. Corriger la pièce puis renvoyer le lot. Limites de 50 Mio par requête, formulaire compris, 300 entrées et 200 Mio décompressés par archive. Pas d’archives imbriquées ni protégées par mot de passe.
2. Suivre la progression. La page actualise les compteurs toutes les trois secondes pendant le traitement. Après interruption, rouvrir cette rubrique. Les doublons binaires actifs sont écartés. En cas de texte ou de numéro similaire, comparer les pièces avant tout retrait.
3. Vérifier les pages indiquées sans texte lisible, même lorsque le traitement du document est terminé. Une page blanche et une lecture manquée peuvent donner le même résultat. Cliquer sur le nom pour comparer les pages, les feuilles et le texte OCR à l’original. Si le lien expire, recharger la page. Après correction d’un incident, choisir « Relancer les lectures en erreur » pour reprendre les seules pièces actives en échec de ce dossier. Les ZIP reprennent à la dernière entrée traitée. Si une archive est endommagée, la corriger puis la redéposer.
4. Vérifier la catégorie, le fournisseur et le numéro suggérés. Compléter l’établissement, le compteur, l’exercice et l’année. Saisir un motif puis enregistrer. Cette validation porte uniquement sur le classement. Les erreurs de lecture permettent une relance ou un classement manuel.
5. Pour une correction de fichier, déposer une nouvelle version sur la fiche de la pièce. Pour écarter un original, utiliser le retrait motivé. Les versions antérieures et les retraits restent consultables. Les pièces issues d’un ZIP se gèrent individuellement.

## Contrôle énergie et comptabilité

1. Renseigner les compteurs et les exercices du dossier. Dans « Documents et analyse », ouvrir chaque pièce et enregistrer son classement après vérification.
2. Ouvrir « Contrôle énergie et comptabilité » dans le dossier. Choisir « Contrôler ». Comparer chaque proposition avec l’original. Le lien de page mène au texte et, pour les PDF et images, à l’aperçu. Pour un tableur, vérifier également les colonnes du fichier téléchargé.
3. Vérifier les dates incluses, le compteur à 14 chiffres ou l’exercice, les unités, les signes et les pages. Pour une facture multisite ou plusieurs périodes, enregistrer une ligne puis choisir la ligne suivante et relire la page voulue. Ne pas répéter le total de la facture sur chaque site. Vérifier les lignes de taxe séparément. Un poste comptable peut être exclu de la sélection.
4. Indiquer un motif. Garder un brouillon en cas de doute. Après comparaison avec l’original, cocher la confirmation et valider. Une correction crée une nouvelle version. Un brouillon ou une ligne écartée suspend la version précédente. Après reclassement, vérifier à nouveau les données.
5. Examiner les périodes à compléter et filtrer les cumuls par site ou compteur. Les relevés ne remplacent pas une facture. Les pièces en chevauchement ou en doublon possible sont suspendues. Les avoirs et régularisations sont isolés pour rapprochement manuel. Les périodes ventilées sans détail sont estimées. Les montants comptables restent séparés par source.

Les données fiscales locales ne sont pas synchronisées avec Render. Les fonctions de facturation nécessitent une installation séparée de Finance et un profil émetteur complet.
