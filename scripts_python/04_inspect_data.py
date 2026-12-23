import json
import csv
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data_raw"

nvd_ids = set()
cisa_ids = set()
epss_ids = set()

total_nvd = 0
with_cvss = 0
with_cwe = 0

print("=" * 55)
print("CYBERWATCH - INSPECTION DES DONNEES")
print("=" * 55)

# 1. Inspection NIST NVD

print("\n--- SOURCE 1 : NIST NVD ---")

for year in range(2020, 2026):

    path = DATA_DIR / f"nvdcve-2.0-{year}.json"

    with open(path, encoding="utf-8") as file:
        data = json.load(file)

    vulnerabilities = data["vulnerabilities"]
    count = len(vulnerabilities)

    total_nvd += count

    for item in vulnerabilities:

        cve = item["cve"]

        nvd_ids.add(cve["id"])

        metrics = cve.get("metrics", {})

        if any(
            key.startswith("cvssMetric") and values
            for key, values in metrics.items()
        ):
            with_cvss += 1

        if any(
            description.get("value", "").startswith("CWE-")
            for weakness in cve.get("weaknesses", [])
            for description in weakness.get("description", [])
        ):
            with_cwe += 1

    print(f"{year} : {count:,} CVE")

print(f"\nTotal NVD : {total_nvd:,}")
print(f"CVE uniques : {len(nvd_ids):,}")
print(f"Doublons : {total_nvd - len(nvd_ids):,}")
print(f"Avec score CVSS : {with_cvss:,}")
print(f"Avec categorie CWE : {with_cwe:,}")

# 2. Inspection CISA KEV

print("\n--- SOURCE 2 : CISA KEV ---")

with open(
    DATA_DIR / "known_exploited_vulnerabilities.csv",
    encoding="utf-8-sig",
    newline=""
) as file:

    reader = csv.DictReader(file)

    for row in reader:
        cisa_ids.add(row["cveID"].strip())

print(f"CVE uniques CISA : {len(cisa_ids):,}")

# 3. Inspection FIRST EPSS

print("\n--- SOURCE 3 : FIRST EPSS ---")

with open(
    DATA_DIR / "epss_scores.csv",
    encoding="utf-8-sig",
    newline=""
) as file:

    first_line = file.readline()

    if not first_line.startswith("#"):
        file.seek(0)

    reader = csv.DictReader(file)

    for row in reader:
        epss_ids.add(row["cve"].strip())

print(f"CVE uniques EPSS : {len(epss_ids):,}")

# 4. Comparaison des sources

print("\n--- CORRESPONDANCE DES SOURCES ---")

print(f"NVD + CISA : {len(nvd_ids & cisa_ids):,}")
print(f"NVD + EPSS : {len(nvd_ids & epss_ids):,}")
print(f"CISA + EPSS : {len(cisa_ids & epss_ids):,}")

common = nvd_ids & cisa_ids & epss_ids

print(f"Communes aux 3 sources : {len(common):,}")

print("\n--- DONNEES COMPLEMENTAIRES ---")

print(f"NVD sans EPSS : {len(nvd_ids - epss_ids):,}")
print(f"NVD absentes de KEV : {len(nvd_ids - cisa_ids):,}")

print("\n[OK] Inspection terminee.")