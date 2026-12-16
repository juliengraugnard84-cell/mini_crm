"""ALEO quote request with a separate, restricted partner version."""
from datetime import time
from decimal import Decimal
import re
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.platypus import CondPageBreak, LongTable, Paragraph, SimpleDocTemplate, Spacer, TableStyle


LABELS = {"electricite": "Électricité", "gaz": "Gaz"}
NAVY = "#16344B"
BLUE = "#1269A2"
TEAL = "#006F65"
MUTED = "#496378"
WIDTH = A4[0] - 80
LOGO = Path(__file__).parent / "static" / "branding" / "aleo-conseils-logo.png"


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


def car_mwh(value):
    """Unqualified CRM entries are MWh. Preserve free text without guessing."""
    raw = str(value).strip() if value is not None else ""
    match = re.fullmatch(r"(\d+(?:\s\d{3})*(?:[.,]\d+)?)\s*([kmg]?wh)?(?:\s*/\s*an)?", raw, re.I)
    if not match:
        return raw
    amount = Decimal("".join(match[1].split()).replace(",", "."))
    unit = (match[2] or "MWh").lower()
    amount = amount.scaleb({"wh": -6, "kwh": -3, "mwh": 0, "gwh": 3}[unit])
    return format(amount.normalize(), "f").replace(".", ",") + " MWh"


def paragraph(text, size=10, color=NAVY, bold=False):
    style = ParagraphStyle("brief", fontName="Helvetica-Bold" if bold else "Helvetica",
                           fontSize=size, leading=size+3, textColor=HexColor(color))
    return Paragraph(text, style)


def grid(items, columns=3, background="#F0F5FA", accent=MUTED):
    """Keep each label above its value, allowing long values to wrap."""
    cells = [[paragraph(label, 9, accent, True), paragraph(display(value), 11)]
             for label, value in items if display(value)]
    if not cells:
        return []
    columns = min(columns, len(cells))
    rows = [cells[i:i+columns] for i in range(0, len(cells), columns)]
    rows[-1].extend([""] * (columns-len(rows[-1])))
    style = TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), HexColor(background)),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEABOVE", (0, 1), (-1, -1), 1, HexColor("#FFFFFF")),
    ])
    return [LongTable(rows, colWidths=[WIDTH/columns]*columns, style=style, splitInRow=1)]


def lines(items, compact):
    """Pair short conditions on multisite requests, keeping long notes readable."""
    rows = []
    free = 0
    for label, value in items:
        text = display(value)
        if not text:
            continue
        field = f'<font color="{MUTED}">{label}</font> &nbsp; <b>{text}</b>'
        width = stringWidth(label, "Helvetica", 10) + stringWidth(text, "Helvetica-Bold", 10) + 10
        if compact and width <= free:
            rows[-1] += " &nbsp; · &nbsp; " + field
            free = 0
        else:
            rows.append(field)
            free = WIDTH - 212 - 16 - 16 - width
    return "<br/>".join(rows)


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
        reference = display(point.get("reference_code")) or "À préciser"
        location = "<br/>".join(filter(None, [display(site), display(address)]))
        if not single_site and display(site):
            combined = reference + "  ·  " + display(site)
            if stringWidth(combined, "Helvetica-Bold", 11) < 196:
                reference, location = combined, display(address)
        yield [[paragraph(reference, 11, bold=True), paragraph(location, 10, MUTED)],
               paragraph(lines(items, not single_site) or "-", 10)]


def cotation_pdf(data, scope, *, complete):
    stream = BytesIO()
    title = " et ".join(LABELS[key] for key in scope)
    company = display(data.get("entreprise_nom") or data.get("client_name")) or "Entreprise à préciser"
    doc = SimpleDocTemplate(stream, pagesize=A4, leftMargin=34, rightMargin=34,
                            topMargin=86, bottomMargin=48, pageCompression=1,
                            title=f"Demande de cotation - {title}", author="ALEO Conseils")

    def frame(canvas, doc):
        width, height = A4
        canvas.drawImage(str(LOGO), 33, height-72, 156.4, 60, mask="auto")
        canvas.setFillColor(HexColor(NAVY))
        canvas.setFont("Helvetica-Bold", 19)
        canvas.drawRightString(width-40, height-39, "Demande de cotation")
        canvas.setFillColor(HexColor(BLUE))
        canvas.setFont("Helvetica", 11)
        reference = f"N° {data['id']}    /    {title}"
        if doc.page > 1:
            name = " ".join(str(data.get("entreprise_nom") or data.get("client_name") or "").split())
            short = name[:34]
            while short and canvas.stringWidth(short + "...    /    " + reference, "Helvetica", 11) > 350:
                short = short[:-1]
            if short:
                reference = short + ("..." if short != name else "") + "    /    " + reference
        canvas.drawRightString(width-40, height-57, reference)
        canvas.setStrokeColor(HexColor("#46A4D9"))
        canvas.line(40, height-76, width-40, height-76)
        canvas.setStrokeColor(HexColor("#CAD9DE"))
        canvas.line(40, 40, width-40, 40)
        canvas.setFillColor(HexColor(NAVY))
        canvas.setFont("Helvetica", 9)
        version = "Version intégrale" if complete else "Version partenaire"
        canvas.drawString(40, 23, f"ALEO Conseils   /   Demande n° {data['id']}   /   {version}")
        canvas.drawRightString(width-40, 23, f"Page {doc.page}")

    story = [paragraph(company, 20, bold=True),
             Spacer(1, 9)]
    story.extend(grid([("SIRET", data.get("siret")), ("Code NAF", data.get("code_naf")),
                       ("Remise de l'offre", data.get("date_remise_offre"))], accent=BLUE))
    if complete:
        groups = [
            [("Adresse de facturation", "adresse_facturation")],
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
            # The CRM copies the first point into these legacy fields.
            points = data.get("delivery_points") or []
            first = points[0] if len(points) > 1 else {}
            general = [("Site", "site_nom", "site_label"),
                       ("Adresse de consommation", "adresse_consommation", "address"),
                       ("Fournisseur actuel", "fournisseur_actuel", "supplier")]
            groups.insert(1, [(label, key) for label, key, field in general
                              if data.get(key) != first.get(field)])
        for group in groups:
            block = grid([(label, data.get(key)) for label, key in group], background="#F6F8FA")
            if block:
                story.extend([Spacer(1, 2), *block])
    else:
        story.extend([Spacer(1, 10), paragraph("Merci de préciser dans votre offre les prix HT, les conditions de fourniture et la durée de validité.")])
    for energy in scope:
        gas = energy == "gaz"
        prefix = "gaz_" if gas else "elec_"
        rows = list(delivery_rows(data, energy, complete))
        color = TEAL if gas else BLUE
        count = len(rows)
        heading = f'{LABELS[energy]} &nbsp; <font size="10" color="{MUTED}">{count} point{"s" if count > 1 else ""} de livraison</font>'
        terms = [("Début de fourniture", "debut_fourniture"), ("Fin de fourniture", "fin_fourniture"),
                 ("Durée (mois)", "nb_mois"), ("Segment", "segment")]
        if complete:
            terms.append(("Fournisseur actuel", "fournisseur_actuel"))
        extra = [("Profil", "profil")] if gas else [
            ("Acheminement", "formule_acheminement"), ("Pointe", "pointe"),
            ("HPH", "hph"), ("HCH", "hch"), ("HPR", "hpr"), ("HCE", "hce")]
        values = [("CAR", car_mwh(data.get(prefix+"car")))] + [
            (label, data.get(prefix+key)) for label, key in terms] + [
            (label, data.get(key)) for label, key in extra]
        columns = 3
        if len(data.get("delivery_points") or []) > 1:
            values = [(label.replace(" de fourniture", ""), value) for label, value in values]
            if all(stringWidth(display(v), "Helvetica", 11) <= WIDTH/5-16
                   for _, v in values):
                columns = 5
        specs = grid(values, columns, background="#E7F5F1" if gas else "#EAF4FD", accent=color)
        headers = ["Gaz · PCE et site" if gas else "Électricité · PDL / PRM et site", "Conditions du point"]
        rows.insert(0, [paragraph(h, 10, "#FFFFFF", True) for h in headers])
        style = TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HexColor(color)),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [HexColor("#FFFFFF"), HexColor("#F6F8FA")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("LINEBELOW", (0, 1), (-1, -1), .4, HexColor("#CAD9DE")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ])
        widths = [212, WIDTH-212]
        # Keep the section heading with its specifications and first delivery point.
        first = LongTable(rows[:2], colWidths=widths, style=style)
        section = [Spacer(1, 12), paragraph(heading, 16, color, True), Spacer(1, 6), *specs]
        needed = sum(t.wrap(WIDTH, A4[1])[1] for t in [*section, first])
        story.extend([CondPageBreak(min(needed, 690)), *section,
                      LongTable(rows, colWidths=widths, style=style, repeatRows=1, splitInRow=1)])
    doc.build(story, onFirstPage=frame, onLaterPages=frame)
    stream.seek(0)
    return stream
