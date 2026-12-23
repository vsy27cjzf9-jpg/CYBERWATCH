import urllib.request
import gzip
import shutil
import csv
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data_raw"

DATA_DIR.mkdir(exist_ok=True)

URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

compressed = DATA_DIR / "epss_scores.csv.gz"
extracted = DATA_DIR / "epss_scores.csv"

print("Telechargement des scores EPSS...")

urllib.request.urlretrieve(URL, compressed)

print("Extraction du fichier...")

with gzip.open(compressed, "rb") as source:
    with open(extracted, "wb") as destination:
        shutil.copyfileobj(source, destination)

compressed.unlink()

with open(extracted, encoding="utf-8-sig", newline="") as file:

    metadata = file.readline().strip()

    if not metadata.startswith("#"):
        file.seek(0)
        metadata = "Non disponible"

    reader = csv.DictReader(file)

    if not reader.fieldnames or "cve" not in reader.fieldnames:
        raise ValueError("Format CSV inattendu.")

    count = sum(1 for row in reader)

print("[OK] Fichier EPSS telecharge avec succes.")
print(f"Metadonnees : {metadata}")
print(f"Nombre de vulnerabilites : {count}")
print(f"Colonnes disponibles : {reader.fieldnames}")