# Architecture de Synergy Accise

Le point d’entrée app.py appelle register_accise. Le Blueprint /admin/accise/ réutilise la session, la protection CSRF, la connexion get_db et les composants Jinja du CRM. Les traitements de phase 1 sont synchrones et bornés aux données administratives. Aucun service supplémentaire.

- accise/__init__.py expose le tableau de bord, les formulaires et les contrôles d’accès.
- accise/domain.py décrit les champs autorisés, statuts, unités et alertes de suivi.
- accise/database.py concentre le rattachement CRM, les transactions et le journal.
- templates/accise et static/accise.css portent la présentation. Graphiques HTML sans bibliothèque distante supplémentaire.

La fiche administrative est un instantané par dossier. Plusieurs dossiers peuvent concerner une entreprise. Les sites, compteurs, contrats et exercices alimenteront les futurs périmètres fiscaux. Aucun périmètre ni droit n’est déduit automatiquement.

La rubrique commerciale Dossiers CSPE conserve ses règles et ses données. Les modules Finance et commissions ne reçoivent aucun enregistrement Accise. Les synchronisations crm_sync et document_sync ne transportent aucune table ou pièce Accise.

Pour la phase 2, prévoir un préfixe privé accise/ et une file PostgreSQL avec réservation atomique, reprise, limites de mémoire, dédoublonnage et indicateurs de progression. Valider le dimensionnement sur Render avant d’autoriser le traitement de lots.
