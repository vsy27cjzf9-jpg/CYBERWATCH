
# CYBERWATCH

## Plateforme décisionnelle d'analyse des vulnérabilités informatiques

Projet académique SGBDR — 3ème année ingénierie informatique.

**Réalisé par :** Hiba Sabri

## Présentation

CYBERWATCH est un projet décisionnel consacré à l'analyse
des vulnérabilités informatiques à partir de données réelles.

L'objectif est d'étudier leur évolution, leur gravité et
leur probabilité d'exploitation afin de faciliter
la priorisation des actions de cybersécurité.

## Sources de données

- NIST NVD : https://nvd.nist.gov/
- CISA KEV : https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- FIRST EPSS : https://www.first.org/epss/

Périmètre : millésimes CVE 2020-2025.
Date de référence EPSS : 22 décembre 2026.

## Résultats obtenus

| Indicateur | Valeur |
|---|---:|
| Vulnérabilités uniques | 188 982 |
| CVE avec score CVSS | 180 548 |
| CVE avec score EPSS | 181 510 |
| CVE présentes dans KEV | 1 033 |
| Éditeurs | 16 636 |
| Produits | 68 831 |
| Catégories CWE | 732 |
| Doublons CVE | 0 |
| Fichiers CSV | 8 |
| Lignes exportées | 1 047 250 |

## Technologies

- Python 3.12
- Pandas
- OpenPyXL
- XlsxWriter
- Microsoft Excel
- MySQL Workbench (à venir)
- Power BI (à venir)
- QlikView (à venir)

## Architecture des données

- 1 table de faits
- 5 tables de dimensions
- 2 tables d'association

## Structure du projet

```text
CYBERWATCH/
├── data_raw/
├── data_processed/
├── scripts_python/
├── documentation/
├── scripts_sql/
├── power_bi/
├── qlikview/
├── presentation/
├── .gitignore
└── README.md
```

Les données brutes ne sont pas versionnées sur GitHub
en raison de leur taille. Elles peuvent être téléchargées
à nouveau à l'aide des scripts Python.

## État d'avancement

- [x] Collecte des données réelles
- [x] Inspection et contrôle des données
- [x] Nettoyage et transformation ETL
- [x] Modélisation dimensionnelle
- [x] Génération des fichiers CSV
- [x] Génération du classeur Excel
- [ ] Dictionnaire détaillé des données
- [ ] Contrôle de l'intégrité référentielle
- [ ] Création de la base MySQL
- [ ] Sécurisation de la base
- [ ] Tableau de bord Power BI
- [ ] Tableau de bord QlikView
- [ ] Rapport et présentation finale

## Statut

Projet en cours de développement.
