import os
import unittest
from datetime import date, time
from io import BytesIO
from unittest.mock import MagicMock, patch

from pypdf import PdfReader

os.environ['LOCAL_MODE'] = '1'
import app as crm
from cotation_pdf import energies, cotation_pdf


def example():
    return dict(id=45, entreprise_nom="Ateliers Rive & Bois", siret="00000000000000",
                energie_type="elec_gaz", site_mode="multi", date_remise_offre=date(2027, 1, 15),
                elec_debut_fourniture=date(2027, 3, 1), elec_segment="C4", elec_car="72 MWh",
                gaz_segment="T2", gaz_car="180 MWh", profil="P012", gaz_nb_mois=24,
                signataire_email="secret@example.net", marge_souhaitee="secret",
                commentaire="secret", commercial_name="secret",
                delivery_points=[
                    dict(cotation_id=45, energy_type=kind, reference_code=f"{i:014}",
                         site_label=site, address=address, date_echeance=date(2027, 2, 28),
                         puissance_souscrite=power, commentaire="secret", supplier="Fournisseur A")
                    for i, kind, site, address, power in [
                        (1, "electricite", "Atelier", "12 rue du Lac, 87000 Limoges", "48 kVA"),
                        (2, "electricite", "Dépôt", "8 rue des Prés, 87000 Limoges", "36 kVA"),
                        (3, "gaz", "Atelier", "12 rue du Lac, 87000 Limoges", "")]])


class CotationPdfTests(unittest.TestCase):
    def test_scopes_and_privacy(self):
        data = example()
        for scope in (energies(data), ["electricite"], ["gaz"]):
            pdf = cotation_pdf(data, scope, complete=False)
            self.assertLess(len(pdf.getvalue()), 30000)
            pages = PdfReader(pdf).pages
            self.assertEqual(len(pages), 1)
            text = pages[0].extract_text()
            self.assertNotIn("secret", text)
            self.assertIn("15/01/2027", text)
            for point in data["delivery_points"]:
                self.assertEqual(point["reference_code"] in text, point["energy_type"] in scope)
            self.assertEqual("P012" in text, "gaz" in scope)
            self.assertEqual("48 kVA" in text, "electricite" in scope)

    def test_full_form(self):
        data = example()
        data["energie_type"] = "electricite"
        self.assertEqual(energies(data), ["electricite", "gaz"])
        data.update(signataire_nom="Martin", fonction_signataire="Direction", signataire_tel="0555555555",
                    signataire_mobile="0606060606", date_negociation=date(2027, 1, 21),
                    heure_negociation=time(14, 30), adresse_facturation="4 rue du Port",
                    commentaire="Demande urgente", marge_souhaitee="7 €/MWh", type_compteur="Linky",
                    elec_fournisseur_actuel="Actuel", gaz_fournisseur_actuel="Autre")
        data["delivery_points"][1].update(heure_negociation=time(8, 15), commentaire="Dépôt fermé",
                                         marge_souhaitee="3 €/MWh", duree_souhaitee_mois=36)
        pdf = cotation_pdf(data, energies(data), complete=True)
        text = " ".join(" ".join(p.extract_text() for p in PdfReader(pdf).pages).split())
        for field in ("Martin", "Direction", "0555555555", "0606060606", "21/01/2027", "14:30",
                      "4 rue du Port", "Demande urgente", "7 €/MWh", "Linky", "Actuel", "Autre",
                      "08:15", "Dépôt fermé", "3 €/MWh", "36", "secret@example.net"):
            self.assertIn(field, text)

    def test_long_list(self):
        data = example()
        data["siret"] = "12345678901234"
        data["delivery_points"] = [dict(data["delivery_points"][0], reference_code=f"{i:014}")
                                   for i in range(60)]
        pages = PdfReader(cotation_pdf(data, ["electricite"], complete=True)).pages
        self.assertGreater(len(pages), 1)
        texts = [p.extract_text() for p in pages]
        self.assertTrue(all("PDL / PRM" in text for text in texts))
        for i in range(60):
            self.assertEqual("".join(texts).count(f"{i:014}"), 1)

    def test_endpoint(self):
        client = crm.app.test_client()
        path = "/admin/cotations/45/pdf"
        conn = MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        data = example()
        cur.fetchall.return_value = data.pop("delivery_points")
        cur.fetchone.return_value = data
        with patch.object(crm, "get_db", return_value=conn), patch.object(
                crm, "session_user_is_active", return_value=True), patch.object(
                crm, "ensure_cotation_delivery_points_schema"):
            self.assertEqual(client.get(path).status_code, 302)
            for role in ("commercial", "admin"):
                with client.session_transaction() as session:
                    session["user"] = dict(id=1, role=role, username="Test")
                if role == "commercial":
                    self.assertEqual(client.get(path).status_code, 302)
            result = client.get(path + "?energie=")
            self.assertEqual(result.mimetype, "application/pdf")
            self.assertIn("electricite-gaz.pdf", result.headers["Content-Disposition"])
            self.assertIn("secret", PdfReader(BytesIO(result.data)).pages[0].extract_text())
            short = client.get(path + "?version=partenaire")
            self.assertNotIn("secret", PdfReader(BytesIO(short.data)).pages[0].extract_text())
            self.assertEqual(result.headers["Cache-Control"], "private, no-store")
            self.assertEqual(client.get(path + "?energie=autre").status_code, 400)
            cur.fetchall.return_value = []
            cur.fetchone.return_value = dict(id=45, energie_type="gaz", pdl_pce="000045")
            self.assertEqual(client.get(path + "?energie=electricite").status_code, 400)
            text = PdfReader(BytesIO(client.get(path).data)).pages[0].extract_text()
            self.assertIn("000045", text)
            self.assertNotIn("PDL", text)
            cur.fetchone.return_value = None
            self.assertEqual(client.get(path).status_code, 404)
