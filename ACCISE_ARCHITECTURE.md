# Architecture de Synergy Accise

## Phase 8 · tableau de bord

Le calcul des indicateurs regroupe les lectures par sélection. Les opérations excluent les corps de courriers. Les coûts, les dernières études hors simulation et les factures privées sont rapprochés par dossier. Les empreintes restent calculées sur les mêmes valeurs, dans le même ordre. Le contrôle de validité est partagé avec la préparation des formulaires. La fiche conserve la lecture détaillée.

## Suivi et rapports · phase 7

La vue de suivi relit le périmètre, les contrôles et les dernières études hors simulation. L’empreinte de soumission inclut la date, les sources, les versions du suivi, les factures et les coûts. Un changement impose de recharger avant validation. Les actions de suivi ne modifient pas la révision des sources fiscales.

Les rapports sont générés en mémoire à la demande. Les montants potentiels reprennent uniquement les études exploitables au sens du contrôle CERFA. Une estimation de tarif futur dépend des hypothèses saisies pour un point et une année. Aucun moteur de décision supplémentaire.

Le module Finance porte le brouillon, la numérotation, les avoirs et les paiements. Les lignes d’honoraires n’ont aucun lien avec les commissions. Aucun report automatique dans les revenus commerciaux. Les indicateurs Accise restent séparés.

## Assistance facultative · phase 6

assistant.py construit les réponses locales avec les mêmes contrôles et rapprochements que la phase 3 et les études hors simulation de phase 4. Les questions restent locales. La reconnaissance des thèmes repose sur des mots clés, avec reprise limitée du thème précédent. Les montants, conditions et dates viennent des études en cours de validité.

ai_routes.py sépare la préparation, la confirmation signée de cinq minutes et l’exécution. ai_provider.py utilise l’API Responses en HTTPS sans outil, redirection, envoi de fichier ni relance automatique. Voir le [guide des réponses structurées](https://developers.openai.com/api/docs/guides/structured-outputs?api-mode=responses) et la [référence de création](https://developers.openai.com/api/reference/resources/responses/methods/create). La demande précise store=false. Le schéma strict et les contrôles locaux bornent les résultats à des étiquettes autorisées et des citations exactes. Les synthèses et courriers assemblent localement des lignes choisies. Un texte documentaire ne devient jamais une action.

Le cache est limité au dossier. Son empreinte inclut le modèle, la tâche, la version du moteur, la source et la page. Pour un document, le contexte inclut le SHA-256 du fichier, la révision et le moteur de lecture. Les réservations sont sérialisées sous verrou transactionnel PostgreSQL puis validées avant l’appel. La provision utilise les octets UTF-8 du corps plus une marge de 2 048 jetons et 1 400 jetons maximum en sortie. Le coût après réponse utilise les compteurs d’entrée et sortie sans remise. Une réponse écartée avec consommation connue reste comptabilisée. Une panne sans consommation vérifiable conserve la provision et bloque une nouvelle demande identique.

## Formulaires · phase 5

Les quatre fichiers JSON de accise/cerfa associent les millésimes 2026 à une empreinte et à des champs AcroForm précis. cerfa_pdf.py contrôle l’arbre des champs et les annotations, conserve les originaux et relit les valeurs générées. Les cases sélectionnées utilisent un tracé vectoriel indépendant des polices locales. Le chemin de superposition sur PDF sans champs exige des zones définies et vérifiées. Aucun des quatre originaux ne le nécessite.

declarations.py vérifie les lignes de l’étude, les seuils et le sens des soldes avant report. forms.py contrôle les droits, la version de l’étude, la dernière revue de chaque modèle et les validations. L’aperçu PNG passe par le processus PDFium isolé, sans accès direct au ZIP. Le bordereau de saisie est produit par ReportLab. Le suivi des versions utilise les pages publiques de la DGFiP sans authentification ni donnée de dossier.

## Référentiel et études · phase 4

fiscal.py ne dépend ni de Flask ni d’une IA. Les modèles se limitent à des opérations déterminées dans le code. Les champs descriptifs ne sont jamais exécutés. tax.py relit les contrôles actifs, vérifie le rattachement au dossier et à l’exercice, confronte les sources, sélectionne les versions validées et inscrit un événement métier. Le calcul porte sur un exercice entier à l’échelle de l’entreprise. La comparaison de tranches n’atteste pas les conditions d’activité.

Les volumes mesurés sont convertis en MWh. La comparaison utilise les produits croisés avant arrondi. Le minimum affiché est arrondi au kWh supérieur. Le solde au centime avec demi vers le haut ne convient qu’aux méthodes dont la revue a confirmé cet arrondi. Les échéances sont évaluées en dates civiles. Un changement de version du registre, même pour une règle non utilisée, de révision du dossier, de pièce, de traitement ou de contrôle invalide prudemment les études. Une échéance franchie impose un nouveau calcul. Les résultats anciens restent consultables comme archives. La prochaine phase devra contrôler cette validité avant toute réutilisation.

## Lecture et contrôle · phase 3

À l’ouverture du contrôle, analysis.py examine les pages de la phase 2 ou une page sélectionnée. L’association de mots, unités, libellés et codes propose des valeurs. Le signal de confiance est qualitatif. Une lecture OCR, un libellé isolé ou des valeurs divergentes demandent une vérification particulière. Les documents complexes peuvent nécessiter une saisie manuelle.

controls.py gère l’écran administrateur et les versions. reconcile.py consolide les lignes confirmées actives et compatibles avec leur contexte. Les dates sont inclusives. Les parts temporelles sont calculées par différence des proratas cumulés en jours, avec solde sur la dernière part. Une ventilation sans relevé de détail passe en estimation sur l’axe concerné. Les exercices bornent la recherche des factures manquantes, limitée à la vie du compteur. Sans exercice, utiliser les bornes du compteur ou les intervalles internes documentés.

Les écarts de produit entre assiette, tarif et montant sont des contrôles arithmétiques au centime. Aucun calcul de droit fiscal ou de valeur ajoutée réglementaire. Les versions ultérieures du moteur devront vérifier les références de contrôle avant de réutiliser un résultat.

Le point d’entrée app.py appelle register_accise. Le Blueprint /admin/accise/ réutilise la session, la protection CSRF, la connexion get_db et les composants Jinja du CRM. Les traitements de phase 1 sont synchrones et bornés aux données administratives. Aucun service supplémentaire.

- accise/__init__.py expose le tableau de bord, les formulaires et les contrôles d’accès.
- accise/domain.py décrit les champs autorisés, statuts, unités et alertes de suivi.
- accise/database.py concentre le rattachement CRM, les transactions et le journal.
- templates/accise et static/accise.css portent la présentation. Graphiques HTML sans bibliothèque distante supplémentaire.

La fiche administrative est un instantané par dossier. Plusieurs dossiers peuvent concerner une entreprise. Les sites, compteurs, contrats et exercices alimenteront les futurs périmètres fiscaux. Aucun périmètre ni droit n’est déduit automatiquement.

La rubrique commerciale Dossiers CSPE conserve ses règles et ses données. Les modules Finance et commissions ne reçoivent aucun enregistrement Accise. Les synchronisations crm_sync et document_sync ne transportent aucune table ou pièce Accise.

## Phase 2

Les routes de accise/documents.py héritent du contrôle du Blueprint. intake.py vérifie le lot, les signatures et les inventaires, attribue des clés opaques sous accise/<dossier>/originaux/ et vérifie les empreintes en lecture. Le classement reste en base pour permettre les corrections sans copie des originaux. Les entreprises autonomes n’ont pas nécessairement d’identifiant commercial.

jobs.py utilise une connexion dédiée, un verrou consultatif PostgreSQL de session et un seul traitement à la fois, sans Redis. La file est réveillée après un dépôt, une relance ou à la consultation d’une liste en attente. Après arrêt du serveur, rouvrir les documents pour reprendre. Les ZIP sont traités par lots de douze entrées. Chaque entrée est validée et enregistrée avec sa position de reprise. Les documents attendent leur tour sans monopoliser une requête HTTP. La réception et la copie des originaux restent synchrones.

extract.py tourne dans un sous-processus Python avec environnement réduit et délai de 100 secondes par pièce. Chaque appel à l’exécutable Tesseract est limité à 22 secondes. Après une lecture vide sur une image non uniforme, le lecteur tente une deuxième lecture en mode texte dispersé dans le même délai global. Sous Linux, les plafonds supplémentaires sont 768 Mio d’espace virtuel et 80 secondes CPU. La classification est indicative, fondée sur le texte et le nom du fichier. Le contrôle par page distingue PDF natif et OCR. Les montants, consommations et cases comptables relèvent de la phase 3.
