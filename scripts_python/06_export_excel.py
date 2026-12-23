
import csv
import xlsxwriter
from pathlib import Path
from collections import Counter

BASE = Path(__file__).resolve().parent.parent
DATA = BASE / "data_processed"
DOC = BASE / "documentation"

DOC.mkdir(exist_ok=True)

OUTPUT = DOC / "CYBERWATCH_Dataset.xlsx"

print("=" * 60)
print("CYBERWATCH - GENERATION EXCEL")
print("=" * 60)

# ==========================================
# 1. CREATION DU CLASSEUR
# ==========================================

workbook = xlsxwriter.Workbook(
    str(OUTPUT),
    {
        "constant_memory": True,
        "strings_to_formulas": False,
        "strings_to_urls": False
    }
)

workbook.set_properties({
    "title": "CYBERWATCH",
    "subject": "Analyse decisionnelle des vulnerabilites",
    "author": "Hiba Sabri",
    "comments": "Sources : NIST NVD, CISA KEV, FIRST EPSS"
})

# ==========================================
# 2. FORMATS
# ==========================================

title = workbook.add_format({
    "bold": True,
    "font_size": 24,
    "font_color": "#FFFFFF",
    "bg_color": "#0F172A",
    "valign": "vcenter"
})

subtitle = workbook.add_format({
    "bold": True,
    "font_size": 12,
    "font_color": "#475569"
})

header = workbook.add_format({
    "bold": True,
    "font_color": "#FFFFFF",
    "bg_color": "#1E3A5F",
    "border": 1,
    "text_wrap": True
})

number = workbook.add_format({
    "num_format": "#,##0"
})

decimal = workbook.add_format({
    "num_format": "0.00"
})

percent = workbook.add_format({
    "num_format": "0.00%"
})

kpi = workbook.add_format({
    "bold": True,
    "font_size": 14,
    "font_color": "#0D9488",
    "num_format": "#,##0"
})

# ==========================================
# 3. FEUILLES PRINCIPALES
# ==========================================

home = workbook.add_worksheet("Accueil")
dashboard = workbook.add_worksheet("Synthese")
dictionary = workbook.add_worksheet("Dictionnaire")
sources = workbook.add_worksheet("Sources")

home.hide_gridlines(2)
dashboard.hide_gridlines(2)

# ==========================================
# 4. PAGE D'ACCUEIL
# ==========================================

home.set_column("A:A", 4)
home.set_column("B:H", 18)
home.set_row(1, 45)

home.merge_range("B2:H2", "CYBERWATCH", title)

home.merge_range(
    "B4:H4",
    "Plateforme decisionnelle de cybersecurite",
    subtitle
)

home.write("B6", "Projet SIGBDR", subtitle)
home.write("B8", "Etudiante : Hiba Sabri")
home.write("B10", "Sources : NIST NVD, CISA KEV, FIRST EPSS")
home.write("B12", "Millesimes CVE : 2020 - 2025")
home.write("B14", "Reference EPSS : 22/12/2026")
home.write("B16", "Architecture : modele dimensionnel")
home.write("B18", "Objectif : analyse et priorisation des vulnerabilites")

# ==========================================
# 5. EXPORTATION DES TABLES
# ==========================================

tables = {
    "fact_vulnerabilite": "Faits",
    "dim_temps": "Temps",
    "dim_criticite": "Criticite",
    "dim_editeur": "Editeurs",
    "dim_produit": "Produits",
    "dim_categorie": "Categories",
    "assoc_vulnerabilite_produit": "Association_Produits",
    "assoc_vulnerabilite_categorie": "Association_CWE"
}

integer_columns = {
    "fact_id", "id_temps", "id_criticite",
    "id_editeur", "id_produit", "id_categorie",
    "annee", "annee_cve", "mois",
    "trimestre", "jour", "exploitation_connue"
}

float_columns = {
    "score_cvss",
    "score_epss",
    "percentile_epss"
}

counts = {}
years = Counter()
severities = Counter()

total = 0
kev_count = 0
cvss_count = 0
epss_count = 0
truncated = 0

for filename, sheetname in tables.items():

    print(f"Exportation : {filename}...")

    sheet = workbook.add_worksheet(sheetname)
    sheet.freeze_panes(1, 0)
    sheet.set_tab_color("#0D9488")
    sheet.set_row(0, 32)

    with open(
        DATA / f"{filename}.csv",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file, delimiter=";")
        columns = reader.fieldnames

        sheet.write_row(0, 0, columns, header)

        for col, name in enumerate(columns):

            width = 22

            if name == "description":
                width = 65

            sheet.set_column(col, col, width)

        row_index = 1

        for record in reader:

            if filename == "fact_vulnerabilite":

                total += 1

                years[record["annee_cve"]] += 1
                severities[record["id_criticite"]] += 1

                kev_count += int(
                    record["exploitation_connue"]
                )

                cvss_count += bool(record["score_cvss"])
                epss_count += bool(record["score_epss"])

            for col, name in enumerate(columns):

                value = record[name]

                if value == "":
                    continue

                if name in integer_columns:

                    sheet.write_number(
                        row_index, col,
                        int(float(value)), number
                    )

                elif name in float_columns:

                    fmt = (
                        decimal if name == "score_cvss"
                        else percent
                    )

                    sheet.write_number(
                        row_index, col,
                        float(value), fmt
                    )

                else:

                    if len(value) > 32767:
                        truncated += 1

                    sheet.write_string(
                        row_index, col, value[:32767]
                    )

            row_index += 1

        counts[filename] = row_index - 1

        sheet.autofilter(
            0, 0, row_index - 1, len(columns) - 1
        )

    print(f"[OK] {sheetname} : {counts[filename]:,} lignes")

# ==========================================
# 6. TABLEAU DE BORD
# ==========================================

print("\nCreation de la synthese...")

dashboard.set_column("A:A", 4)
dashboard.set_column("B:B", 38)
dashboard.set_column("C:C", 20)
dashboard.set_column("D:M", 13)
dashboard.set_row(1, 42)

dashboard.merge_range(
    "B2:M2", "CYBERWATCH - SYNTHESE", title
)

dashboard.write_row(
    "B4", ["Indicateur", "Valeur"], header
)

indicators = [
    ("Nombre total de CVE", total),
    ("Vulnerabilites KEV", kev_count),
    ("CVE avec score CVSS", cvss_count),
    ("CVE avec score EPSS", epss_count),
    ("Nombre d'editeurs", counts["dim_editeur"]),
    ("Nombre de produits", counts["dim_produit"]),
    ("Nombre de categories CWE", counts["dim_categorie"])
]

for row, (label, value) in enumerate(indicators, 4):

    dashboard.write(row, 1, label)
    dashboard.write_number(row, 2, value, kpi)

dashboard.write_row(
    "B14", ["Millesime CVE", "Nombre"], header
)

for row, (year, count) in enumerate(
    sorted(years.items()), 14
):

    dashboard.write_string(row, 1, year)
    dashboard.write_number(row, 2, count, number)

dashboard.write_row(
    "B23", ["Criticite", "Nombre"], header
)

labels = {
    "1": "Non evalue",
    "2": "Nul",
    "3": "Faible",
    "4": "Moyen",
    "5": "Eleve",
    "6": "Critique"
}

for row, (key, label) in enumerate(labels.items(), 23):

    dashboard.write(row, 1, label)
    dashboard.write_number(
        row, 2, severities[key], number
    )

# Graphique par millesime

chart = workbook.add_chart({"type": "column"})

chart.add_series({
    "name": "Vulnerabilites",
    "categories": "=Synthese!$B$15:$B$20",
    "values": "=Synthese!$C$15:$C$20",
    "fill": {"color": "#2563EB"},
    "border": {"none": True},
    "data_labels": {"value": True}
})

chart.set_title({
    "name": "Repartition des CVE par millesime"
})

chart.set_legend({"none": True})
chart.set_size({"width": 650, "height": 310})

dashboard.insert_chart("E4", chart)

# Graphique criticite

pie = workbook.add_chart({"type": "doughnut"})

pie.add_series({
    "categories": "=Synthese!$B$24:$B$29",
    "values": "=Synthese!$C$24:$C$29",
    "points": [
        {"fill": {"color": "#94A3B8"}},
        {"fill": {"color": "#CBD5E1"}},
        {"fill": {"color": "#16A34A"}},
        {"fill": {"color": "#EAB308"}},
        {"fill": {"color": "#F97316"}},
        {"fill": {"color": "#DC2626"}}
    ],
    "data_labels": {"percentage": True}
})

pie.set_title({
    "name": "Repartition par criticite"
})

pie.set_size({"width": 650, "height": 330})

dashboard.insert_chart("E21", pie)

# ==========================================
# 7. DICTIONNAIRE DES TABLES
# ==========================================

dictionary.set_column("A:A", 40)
dictionary.set_column("B:B", 65)
dictionary.set_column("C:C", 18)

dictionary.write_row(
    0, 0,
    ["Table", "Description", "Nombre de lignes"],
    header
)

definitions = {
    "fact_vulnerabilite":
        "Une ligne par vulnerabilite CVE",
    "dim_temps":
        "Dates de publication des vulnerabilites",
    "dim_criticite":
        "Niveaux de gravite harmonises",
    "dim_editeur":
        "Editeurs informatiques identifies via CPE",
    "dim_produit":
        "Produits informatiques affectes",
    "dim_categorie":
        "Categories de faiblesses CWE",
    "assoc_vulnerabilite_produit":
        "Relations entre CVE et produits",
    "assoc_vulnerabilite_categorie":
        "Relations entre CVE et categories CWE"
}

for row, (name, description) in enumerate(
    definitions.items(), 1
):

    dictionary.write(row, 0, name)
    dictionary.write(row, 1, description)
    dictionary.write_number(
        row, 2, counts[name], number
    )

dictionary.freeze_panes(1, 0)

# ==========================================
# 8. SOURCES OFFICIELLES
# ==========================================

sources.set_column("A:A", 22)
sources.set_column("B:B", 85)
sources.set_column("C:C", 55)

sources.write_row(
    0, 0,
    ["Organisme", "URL", "Donnees"],
    header
)

source_rows = [
    [
        "NIST NVD",
        "https://nvd.nist.gov/vuln/data-feeds",
        "CVE, CVSS, CWE et CPE"
    ],
    [
        "CISA KEV",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "Exploitation confirmee"
    ],
    [
        "FIRST EPSS",
        "https://www.first.org/epss/",
        "Probabilites d'exploitation"
    ]
]

for row, values in enumerate(source_rows, 1):
    sources.write_row(row, 0, values)

sources.write_row(
    5, 0,
    ["Date EPSS", "2026-12-22T12:00:22Z"]
)

sources.write_row(
    6, 0,
    ["Version EPSS", "v2026.06.15"]
)

# ==========================================
# 9. FINALISATION
# ==========================================

print("\nEnregistrement du classeur...")

workbook.close()

print("\n--- CONTROLES ---")
print(f"Total CVE : {total:,}")
print(f"CVE KEV : {kev_count:,}")
print(f"CVE avec CVSS : {cvss_count:,}")
print(f"CVE avec EPSS : {epss_count:,}")
print(f"Total lignes exportees : {sum(counts.values()):,}")
print(f"Textes tronques pour Excel : {truncated}")

print("\n[OK] FICHIER EXCEL GENERE.")
print(f"Emplacement : {OUTPUT}")
