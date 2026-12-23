import urllib.request
import csv
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data_raw"

DATA_DIR.mkdir(exist_ok=True)

URL = "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"

destination = DATA_DIR / "known_exploited_vulnerabilities.csv"

print("Telechargement du catalogue CISA KEV...")

urllib.request.urlretrieve(URL, destination)

with open(destination, encoding="utf-8-sig", newline="") as file:
    reader = csv.DictReader(file)

    if not reader.fieldnames or "cveID" not in reader.fieldnames:
        raise ValueError("Format CSV inattendu.")

    rows = list(reader)

print("[OK] Fichier telecharge avec succes.")
print(f"Nombre de vulnerabilites : {len(rows)}")
print(f"Colonnes disponibles : {reader.fieldnames}")