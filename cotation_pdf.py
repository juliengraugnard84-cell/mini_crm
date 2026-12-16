"""Compact quote request with a separate, restricted partner version."""
from datetime import time
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import CondPageBreak, LongTable, Paragraph, SimpleDocTemplate, Spacer, TableStyle


LABELS = {"electricite": "Électricité", "gaz": "Gaz"}
NAVY = "#16344B"
TEAL = "#006F70"


def energies(data):
    kind = (data.get("energie_type") or "").lower().replace("é", "e")
    declared = [key for key, token in (("electricite", "elec"), ("gaz", "gaz")) if token in kind]
    points = data.get("delivery_points") or []
    # Stored points may include another energy even when the main selector is stale.
    # Legacy points synthesized from a shared PDL/PCE have no cotation_id.
    return [key for key in LABELS if key in declared or any(
        p.get("energy_type") == key and (not declared or p.get("cotation_id"))
        for p in points)]


def display(value):
    if isinstance(value, time):
        return value.strftime("%H:%M")
    if hasattr(value, "strftime"):
        return value.strftime("%d/%m/%Y")
    return escape(" ".join(str(value).split())) if value is not None else ""


def fields(items):
    return " &nbsp; / &nbsp; ".join(f"<b>{label}</b> {display(value)}"
                                   for label, value in items if display(value))


def paragraph(text, size=10, color=NAVY, bold=False):
    style = ParagraphStyle("brief", fontName="Helvetica-Bold" if bold else "Helvetica",
                           fontSize=size, leading=size+3, textColor=HexColor(color))
    return Paragraph(text, style)


def delivery_rows(data, energy, complete):
    gas = energy == "gaz"
    points = data.get("delivery_points") or []
    matching = [p for p in points if p.get("energy_type") == energy]
    if not matching:
        # Older gas forms sometimes stored the only PCE in the shared PDL/PCE field.
        ref = data.get("pce" if gas else "pdl_pce")
        if gas and energies(data) == ["gaz"] and not ref:
            ref = data.get("pdl_pce")
        matching = [dict(reference_code=ref)]
    single_site = data.get("site_mode") != "multi" and len(points) <= 1
    for point in matching:
        site = point.get("site_label") or (data.get("site_nom") if single_site else None)
        address = point.get("address") or (data.get("adresse_consommation") if single_site else None)
        supplier = point.get("supplier") or data.get("gaz_fournisseur_actuel" if gas else "elec_fournisseur_actuel")
        if not supplier and single_site and len(energies(data)) == 1:
            supplier = data.get("fournisseur_actuel")
        items = [
            ("Fournisseur actuel", supplier),
            ("Échéance", point.get("date_echeance") or data.get("date_echeance")),
            ("Durée (mois)", point.get("duree_souhaitee_mois") or data.get("duree_souhaitee_mois")),
            ("Compteur", point.get("type_compteur") or data.get("type_compteur")),
            ("Puissance", point.get("puissance_souscrite") or data.get("puissance_souscrite"))
        ]
        if complete:
            items.extend([("Négociation", point.get("date_negociation")),
                          ("Heure", point.get("heure_negociation")),
                          ("Marge souhaitée", point.get("marge_souhaitee")),
                          ("Commentaire", point.get("commentaire"))])
        details = fields(items)
        yield [paragraph(display(point.get("reference_code")) or "À préciser", 9, bold=True),
               paragraph("<br/>".join(filter(None, [display(site), display(address)])) or "-", 9),
               paragraph(details or "-", 9)]


def cotation_pdf(data, scope, *, complete):
    stream = BytesIO()
    title = " et ".join(LABELS[key] for key in scope)
    doc = SimpleDocTemplate(stream, pagesize=A4, leftMargin=30, rightMargin=30,
                            topMargin=68, bottomMargin=45, pageCompression=1,
                            title=f"Demande de cotation - {title}", author="ALEO Conseils")

    def frame(canvas, doc):
        width, height = A4
        canvas.setFillColor(HexColor(NAVY))
        canvas.rect(0, height-54, width, 54, fill=1, stroke=0)
        canvas.setFillColorRGB(1, 1, 1)
        canvas.setFont("Helvetica-Bold", 17)
        canvas.drawString(36, height-33, "Demande de cotation")
        canvas.setFont("Helvetica", 11)
        canvas.drawRightString(width-36, height-32, title)
        canvas.setStrokeColor(HexColor("#CAD9DE"))
        canvas.line(36, 37, width-36, 37)
        canvas.setFillColor(HexColor(NAVY))
        canvas.setFont("Helvetica", 9)
        version = "Version intégrale" if complete else "Version partenaire"
        canvas.drawString(36, 21, f"ALEO Conseils   /   Demande n° {data['id']}   /   {version}")
        canvas.drawRightString(width-36, 21, f"Page {doc.page}")

    story = [paragraph(display(data.get("entreprise_nom") or data.get("client_name")) or "Entreprise à préciser", 15, bold=True)]
    identity = fields([("SIRET", data.get("siret")), ("NAF", data.get("code_naf")),
                       ("Remise de l'offre", data.get("date_remise_offre"))])
    if identity:
        story.extend([Spacer(1, 5), paragraph(identity)])
    if complete:
        groups = [
            [("Facturation", "adresse_facturation")],
            [("Signataire", "signataire_nom"), ("Fonction", "fonction_signataire"),
             ("Téléphone", "signataire_tel"), ("Mobile", "signataire_mobile"),
             ("E-mail", "signataire_email")],
            [("Négociation", "date_negociation"), ("Heure", "heure_negociation"),
             ("Échéance", "date_echeance"), ("Durée souhaitée (mois)", "duree_souhaitee_mois"),
             ("Marge souhaitée", "marge_souhaitee")],
            [("Compteur", "type_compteur"), ("Puissance", "puissance_souscrite")],
            [("Commentaire", "commentaire")],
        ]
        if list(scope) == energies(data):
            groups.insert(1, [("Site", "site_nom"), ("Consommation", "adresse_consommation"),
                              ("Fournisseur actuel", "fournisseur_actuel")])
        for group in groups:
            line = fields([(label, data.get(key)) for label, key in group])
            if line:
                story.extend([Spacer(1, 5), paragraph(line)])
        points = [p for p in data.get("delivery_points", []) if p.get("energy_type") in scope]
        if points:
            count = len(points)
            story.extend([Spacer(1, 5), paragraph(f"{count} point{'s' if count > 1 else ''} de livraison", 10, TEAL, True)])
    else:
        story.extend([Spacer(1, 10), paragraph("Merci de préciser dans votre offre les prix HT, les conditions de fourniture et la durée de validité.")])
    for energy in scope:
        gas = energy == "gaz"
        prefix = "gaz_" if gas else "elec_"
        rows = list(delivery_rows(data, energy, complete))
        story.extend([CondPageBreak(145), Spacer(1, 17), paragraph(LABELS[energy], 13, TEAL, True)])
        terms = [("Début", "debut_fourniture"), ("Fin", "fin_fourniture"),
                 ("Durée (mois)", "nb_mois"), ("Segment", "segment"), ("CAR", "car")]
        if complete:
            terms.append(("Fournisseur actuel", "fournisseur_actuel"))
        extra = [("Profil", "profil")] if gas else [
            ("Acheminement", "formule_acheminement"), ("Pointe", "pointe"),
            ("HPH", "hph"), ("HCH", "hch"), ("HPR", "hpr"), ("HCE", "hce")]
        specs = fields([(label, data.get(prefix+key)) for label, key in terms] +
                       [(label, data.get(key)) for label, key in extra])
        if specs:
            story.extend([Spacer(1, 4), paragraph(specs)])
        headers = ["PCE" if gas else "PDL / PRM", "Site et adresse", "Conditions du point"]
        rows.insert(0, [paragraph(h, 9, "#FFFFFF", True) for h in headers])
        style = TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HexColor(TEAL)),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [HexColor("#EFF5F7"), HexColor("#FFFFFF")]),
            ("LINEBELOW", (0, 1), (-1, -1), .4, HexColor("#CAD9DE")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ])
        story.append(LongTable(rows, colWidths=[105, 179, doc.width-296], style=style,
                               repeatRows=1, splitInRow=1, spaceBefore=7))
    doc.build(story, onFirstPage=frame, onLaterPages=frame)
    stream.seek(0)
    return stream
