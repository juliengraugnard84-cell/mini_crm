# Facturation des commerciaux · recette locale

Le relevé administrateur se consulte dans **CA et facturation → Facturation**. La sélection initiale couvre les commerciaux en fonction et le mois courant. Le CA est le montant enregistré dans Finance pour les commissions restant à facturer. La référence provient du contrat financier. Un tiret indique une valeur absente.

## Contrôles sur données synthétiques

Le 28 décembre 2026, 233 tests Python et 11 tests JavaScript ont réussi. Les tests PostgreSQL utilisent des schémas locaux isolés.

- Vérifier le passage d’année pour janvier, février et mars 2027, puis les dates limites de signature et les dossiers non signés.
- Vérifier les droits sur la page et le PDF, y compris après retrait du rôle administrateur en base.
- Pour novembre 2026, vérifier les signatures de septembre. Le premier commercial a 195 € de commission, un décommissionnement de 25 € et une régularisation de 5 €. Avec 20 € pour le second commercial, le total est de 195 € HT. La contestation de 99 € reste hors calcul.
- Après réservation du premier dossier dans un brouillon, l’ancien lien PDF renvoie 409. Après émission d’un acompte de 50 €, le solde individuel est de 125 €.
- Comparer les montants extraits du PDF et le HTML dans `tests/test_finance_postgres.py`. Vérifier le rendu du seul logo Aléo Conseils, des groupes et des montants sur un export synthétique. Un essai de 120 lignes sur 13 pages conserve les 120 déductions sur la même page que leur commission.

## Échéances et récapitulatif d’équipe

Les signatures du 01/11/26 et du 30/11/26 donnent la même échéance au 01/01/27. Un ancien jour prévu en milieu de mois reste stocké et le prévisionnel utilise le 1er du même mois. Les règlements réels et les factures historiques restent inchangés.

Dans l’exemple de novembre, Alice a 20 € de commissions et Julien 195 € avant ajustements. Le CA Aléo après retenue fournisseur atteint 750 €, les commissions commerciales brutes 215 € et la part admin 75 €. Les trois indicateurs portent sur les dossiers affichés. La part admin est lue une seule fois par revenu. Une part absente donne la mention « À vérifier ». Vérifier l’absence du récapitulatif sur le relevé individuel et son PDF.

L’en-tête du PDF, le pied de page et les métadonnées identifient Aléo Conseils. Le récapitulatif indique pour chaque commercial le CA, les commissions, les ajustements, la part déjà facturée et le montant à facturer HT.

La consultation et l’export ne créent aucune facture. Les historiques et les taux mémorisés restent inchangés.
