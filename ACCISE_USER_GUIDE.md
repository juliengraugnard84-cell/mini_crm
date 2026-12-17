# Synergy Accise · guide de prise en main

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

1. Depuis le dossier, choisir « Documents et analyse ». Glisser plusieurs pièces ou une archive dans la zone de dépôt, puis choisir « Importer et analyser ». Pour un grand dossier, privilégier un ZIP. Limites de 50 Mio par requête, formulaire compris, 300 entrées et 200 Mio décompressés par archive. Pas d’archives imbriquées ni protégées par mot de passe.
2. Suivre la progression. La page actualise les compteurs toutes les trois secondes pendant le traitement. Après interruption, rouvrir cette rubrique. Les doublons binaires actifs sont écartés. En cas de texte ou de numéro similaire, comparer les pièces avant tout retrait.
3. Cliquer sur le nom pour consulter les pages, les feuilles ou le texte OCR. Télécharger l’original pour le comparer. Un lien expiré se renouvelle en rechargeant la page. Pour un ZIP partiellement lu, les pièces déjà importées restent disponibles. Corriger l’archive si nécessaire et redéposer un nouveau ZIP.
4. Vérifier la catégorie, le fournisseur et le numéro suggérés. Compléter l’établissement, le compteur, l’exercice et l’année. Saisir un motif puis enregistrer. Cette validation porte uniquement sur le classement. Les erreurs de lecture permettent une relance ou un classement manuel.
5. Pour une correction de fichier, déposer une nouvelle version sur la fiche de la pièce. Pour écarter un original, utiliser le retrait motivé. Les versions antérieures et les retraits restent consultables. Les pièces issues d’un ZIP se gèrent individuellement.

## Contrôle énergie et comptabilité

1. Renseigner les compteurs et les exercices du dossier. Dans « Documents et analyse », ouvrir chaque pièce et enregistrer son classement après vérification.
2. Ouvrir « Contrôle énergie et comptabilité » dans le dossier. Choisir « Contrôler ». Comparer chaque proposition avec l’original. Le lien de page mène au texte et, pour les PDF et images, à l’aperçu. Pour un tableur, vérifier également les colonnes du fichier téléchargé.
3. Vérifier les dates incluses, le compteur à 14 chiffres ou l’exercice, les unités, les signes et les pages. Pour une facture multisite ou plusieurs périodes, enregistrer une ligne puis choisir la ligne suivante et relire la page voulue. Ne pas répéter le total de la facture sur chaque site. Vérifier les lignes de taxe séparément. Un poste comptable peut être exclu de la sélection.
4. Indiquer un motif. Garder un brouillon en cas de doute. Après comparaison avec l’original, cocher la confirmation et valider. Une correction crée une nouvelle version. Un brouillon ou une ligne écartée suspend la version précédente. Après reclassement, vérifier à nouveau les données.
5. Examiner les périodes à compléter et filtrer les cumuls par site ou compteur. Les relevés ne remplacent pas une facture. Les pièces en chevauchement ou en doublon possible sont suspendues. Les avoirs et régularisations sont isolés pour rapprochement manuel. Les périodes ventilées sans détail sont estimées. Les montants comptables restent séparés par source.

Les données locales ne sont pas synchronisées avec Render. Les conclusions fiscales, formulaires et facturation restent hors périmètre.
