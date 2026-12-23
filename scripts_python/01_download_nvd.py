import urllib.request
import gzip
import shutil
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data_raw"

DATA_DIR.mkdir(exist_ok=True)

BASE_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"

for year in range(2020, 2026):

    filename = f"nvdcve-2.0-{year}.json"
    url = f"{BASE_URL}/{filename}.gz"

    compressed = DATA_DIR / f"{filename}.gz"
    extracted = DATA_DIR / filename

    print(f"Telechargement des donnees {year}...")

    urllib.request.urlretrieve(url, compressed)

    print(f"Extraction du fichier {year}...")

    with gzip.open(compressed, "rb") as source:
        with open(extracted, "wb") as destination:
            shutil.copyfileobj(source, destination)

    compressed.unlink()

    print(f"[OK] {filename}")

print("\nTelechargement termine avec succes.")