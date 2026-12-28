# Facturation des commerciaux · recette locale

Le relevé administrateur se consulte dans **CA et facturation → Facturation**. La sélection initiale couvre les commerciaux en fonction et le mois courant. Le CA est le montant enregistré dans Finance pour les commissions restant à facturer. La référence provient du contrat financier. Un tiret indique une valeur absente.

## Contrôles sur données synthétiques

Le 28 décembre 2026, 231 tests Python et 11 tests JavaScript ont réussi. Les tests PostgreSQL utilisent des schémas locaux isolés.

- Vérifier le passage d’année pour janvier, février et mars 2027, puis les dates limites de signature et les dossiers non signés.
- Vérifier les droits sur la page et le PDF, y compris après retrait du rôle administrateur en base.
- Pour novembre 2026, vérifier les signatures de septembre. Le premier commercial a 195 € de commission, un décommissionnement de 25 € et une régularisation de 5 €. Avec 20 € pour le second commercial, le total est de 195 € HT. La contestation de 99 € reste hors calcul.
- Après réservation du premier dossier dans un brouillon, l’ancien lien PDF renvoie 409. Après émission d’un acompte de 50 €, le solde individuel est de 125 €.
- Comparer les montants extraits du PDF et le HTML dans `tests/test_finance_postgres.py`. Vérifier le rendu du logo, des groupes et des montants sur un export synthétique. Un essai de 120 lignes sur 14 pages conserve les 120 déductions sur la même page que leur commission.

La consultation et l’export ne créent aucune facture. Les historiques, les taux mémorisés et les échéances paramétrées restent inchangés.
