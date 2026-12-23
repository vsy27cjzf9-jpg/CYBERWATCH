
import json
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
RAW = BASE_DIR / "data_raw"
OUT = BASE_DIR / "data_processed"

OUT.mkdir(exist_ok=True)

print("=" * 60)
print("CYBERWATCH - PREPARATION DES DONNEES")
print("=" * 60)

# ==========================================
# 1. CHARGEMENT CISA KEV
# ==========================================

print("\n[1/6] Chargement CISA KEV...")

kev = pd.read_csv(
    RAW / "known_exploited_vulnerabilities.csv"
)

kev = kev.rename(columns={"cveID": "cve_id"})
kev = kev.set_index("cve_id").to_dict("index")

# ==========================================
# 2. CHARGEMENT EPSS
# ==========================================

print("[2/6] Chargement EPSS...")

epss = pd.read_csv(
    RAW / "epss_scores.csv",
    comment="#"
)

epss = epss.rename(columns={"cve": "cve_id"})
epss = epss.set_index("cve_id").to_dict("index")

# ==========================================
# 3. EXTRACTION DES INFORMATIONS NVD
# ==========================================

print("[3/6] Extraction NVD...")

records = []
products = set()
categories = set()
product_links = set()
category_links = set()

def extract_cvss(cve):

    metrics = cve.get("metrics", {})

    for version in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2"
    ]:
        values = metrics.get(version, [])

        if values:
            metric = next(
                (v for v in values
                 if v.get("source") == "nvd@nist.gov"),
                values[0]
            )

            data = metric.get("cvssData", {})

            return (
                data.get("baseScore"),
                data.get("version")
            )

    return None, None


def severity(score):

    if score is None:
        return "NON_EVALUE"

    if score == 0:
        return "NUL"

    if score < 4:
        return "FAIBLE"

    if score < 7:
        return "MOYEN"

    if score < 9:
        return "ELEVE"

    return "CRITIQUE"


def extract_products(node):

    result = set()

    for match in node.get("cpeMatch", []):

        if not match.get("vulnerable", False):
            continue

        criteria = match.get("criteria", "")
        parts = criteria.split(":")

        if len(parts) >= 5:

            vendor = parts[3]
            product = parts[4]

            if vendor not in ("*", "-", "") and \
               product not in ("*", "-", ""):

                result.add((vendor, product))

    for child in node.get("children", []):
        result.update(extract_products(child))

    return result


for year in range(2020, 2026):

    path = RAW / f"nvdcve-2.0-{year}.json"

    with open(path, encoding="utf-8") as file:
        data = json.load(file)

    for item in data["vulnerabilities"]:

        cve = item["cve"]
        cve_id = cve["id"]

        score, version = extract_cvss(cve)

        description = next(
            (
                d["value"]
                for d in cve.get("descriptions", [])
                if d.get("lang") == "en"
            ),
            ""
        )

        kev_data = kev.get(cve_id, {})
        epss_data = epss.get(cve_id, {})

        records.append({
            "cve_id": cve_id,
            "date_publication": cve["published"][:10],
            "date_modification": cve["lastModified"][:10],
            "annee_cve": year,
            "description": description,
            "statut_nvd": cve.get("vulnStatus"),
            "score_cvss": score,
            "version_cvss": version,
            "criticite": severity(score),
            "score_epss": epss_data.get("epss"),
            "percentile_epss": epss_data.get("percentile"),
            "exploitation_connue": int(cve_id in kev),
            "date_ajout_kev": kev_data.get("dateAdded"),
            "date_limite_kev": kev_data.get("dueDate"),
            "ransomware": kev_data.get(
                "knownRansomwareCampaignUse"
            )
        })

        # Produits affectes

        affected = set()

        for config in cve.get("configurations", []):

            for node in config.get("nodes", []):
                affected.update(extract_products(node))

        for vendor, product in affected:

            products.add((vendor, product))

            product_links.add(
                (cve_id, vendor, product)
            )

        # Categories CWE

        for weakness in cve.get("weaknesses", []):

            for desc in weakness.get("description", []):

                cwe = desc.get("value", "")

                if cwe.startswith("CWE-"):

                    categories.add(cwe)
                    category_links.add((cve_id, cwe))

    print(f"  [OK] {year}")

df = pd.DataFrame(records)

assert df["cve_id"].is_unique

# ==========================================
# 4. CONSTRUCTION DES DIMENSIONS
# ==========================================

print("[4/6] Construction des dimensions...")

# Dimension temps

dim_temps = pd.DataFrame({
    "date": sorted(df["date_publication"].unique())
})

dim_temps.insert(
    0, "id_temps", range(1, len(dim_temps) + 1)
)

dates = pd.to_datetime(dim_temps["date"])

dim_temps["annee"] = dates.dt.year
dim_temps["mois"] = dates.dt.month
dim_temps["trimestre"] = dates.dt.quarter
dim_temps["jour"] = dates.dt.day

# Dimension criticite

dim_criticite = pd.DataFrame({
    "id_criticite": range(1, 7),
    "criticite": [
        "NON_EVALUE",
        "NUL",
        "FAIBLE",
        "MOYEN",
        "ELEVE",
        "CRITIQUE"
    ]
})

# Dimension editeur

vendors = sorted({vendor for vendor, _ in products})

dim_editeur = pd.DataFrame({
    "id_editeur": range(1, len(vendors) + 1),
    "nom_editeur": vendors
})

# Dimension produit

dim_produit = pd.DataFrame(
    sorted(products),
    columns=["nom_editeur", "nom_produit"]
)

dim_produit.insert(
    0, "id_produit", range(1, len(dim_produit) + 1)
)

dim_produit = dim_produit.merge(
    dim_editeur,
    on="nom_editeur",
    how="left"
)

# Dimension categorie

dim_categorie = pd.DataFrame({
    "code_cwe": sorted(categories)
})

dim_categorie.insert(
    0, "id_categorie", range(1, len(dim_categorie) + 1)
)

# ==========================================
# 5. CONSTRUCTION DE LA TABLE DE FAITS
# ==========================================

print("[5/6] Construction de la table de faits...")

fact = df.merge(
    dim_temps[["id_temps", "date"]],
    left_on="date_publication",
    right_on="date",
    how="left"
)

fact = fact.merge(
    dim_criticite,
    on="criticite",
    how="left"
)

fact.insert(
    0, "fact_id", range(1, len(fact) + 1)
)

fact = fact.drop(columns=[
    "date",
    "date_publication",
    "criticite"
])

# Association vulnerabilites-produits

assoc_produit = pd.DataFrame(
    sorted(product_links),
    columns=["cve_id", "nom_editeur", "nom_produit"]
)

assoc_produit = assoc_produit.merge(
    dim_produit[
        ["id_produit", "nom_editeur", "nom_produit"]
    ],
    on=["nom_editeur", "nom_produit"],
    how="left"
)

assoc_produit = assoc_produit.merge(
    fact[["fact_id", "cve_id"]],
    on="cve_id",
    how="left"
)

assoc_produit = assoc_produit[
    ["fact_id", "id_produit"]
].drop_duplicates()

# Association vulnerabilites-categories

assoc_categorie = pd.DataFrame(
    sorted(category_links),
    columns=["cve_id", "code_cwe"]
)

assoc_categorie = assoc_categorie.merge(
    dim_categorie,
    on="code_cwe",
    how="left"
)

assoc_categorie = assoc_categorie.merge(
    fact[["fact_id", "cve_id"]],
    on="cve_id",
    how="left"
)

assoc_categorie = assoc_categorie[
    ["fact_id", "id_categorie"]
].drop_duplicates()

# ==========================================
# 6. EXPORTATION CSV
# ==========================================

print("[6/6] Exportation CSV...\n")

tables = {
    "fact_vulnerabilite": fact,
    "dim_temps": dim_temps,
    "dim_criticite": dim_criticite,
    "dim_editeur": dim_editeur,
    "dim_produit": dim_produit[
        ["id_produit", "id_editeur", "nom_produit"]
    ],
    "dim_categorie": dim_categorie,
    "assoc_vulnerabilite_produit": assoc_produit,
    "assoc_vulnerabilite_categorie": assoc_categorie
}

for name, table in tables.items():

    table.to_csv(
        OUT / f"{name}.csv",
        index=False,
        sep=";",
        decimal=".",
        encoding="utf-8-sig"
    )

    print(f"[OK] {name}.csv : {len(table):,} lignes")

# ==========================================
# CONTROLES
# ==========================================

print("\n--- CONTROLES FINAUX ---")

print(f"Total CVE : {len(fact):,}")
print(f"CVE uniques : {fact['cve_id'].nunique():,}")
print(f"Doublons : {fact['cve_id'].duplicated().sum():,}")
print(f"CVE avec CVSS : {fact['score_cvss'].notna().sum():,}")
print(f"CVE avec EPSS : {fact['score_epss'].notna().sum():,}")
print(f"CVE KEV : {fact['exploitation_connue'].sum():,}")

print("\n[OK] GENERATION CSV TERMINEE.")
