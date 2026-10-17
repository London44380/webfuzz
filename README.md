# WebFuzz Pro — Full-Auto Website Security Fuzzing Tool

Fuzzing de répertoires/fichiers et de paramètres sur un site web, avec calibrage de base, filtres sur les réponses et mode automatique complet.
*Fuzzes directories/files and parameters on a website, with baseline calibration and a full-auto mode.*

> **Pour les tests de pénétration autorisés, les CTF et la recherche en sécurité uniquement.**

![Demo: local test page, fictitious content](docs/demo.gif)


## Prérequis
```
pip install requests
```

## Usage
```
python3 webfuzz.py -u https://exemple.com/FUZZ
python3 webfuzz.py -u https://exemple.com/FUZZ --auto
python3 webfuzz.py -u https://exemple.com/FUZZ -m POST -d "user=FUZZ" --mc 200
python3 webfuzz.py -u https://exemple.com/FUZZ -r --depth 3 -e .php,.bak
```

## Options principales
| Option | Rôle |
|---|---|
| `-u`, `--url` | URL cible ; placer `FUZZ` au point d'injection |
| `-w`, `--wordlist` / `--mode` | Wordlist externe ou intégrée |
| `-m`, `--method` | Méthode HTTP (défaut GET) |
| `-t`, `--threads` / `--rate` | Concurrence / limite de requêtes par seconde |
| `-H`, `--header` / `-b`, `--cookie` / `-d`, `--data` | En-têtes, cookie, corps POST (avec `FUZZ`) |
| `--fc` / `--mc` / `--fs` / `--fw` / `--mr` | Filtres sur code, taille, nombre de mots, regex |
| `-r`, `--recursive` / `--depth` | Fuzzing récursif |
| `-e`, `--extensions` | Extensions ajoutées à chaque mot |
| `--auto` | Mode automatique complet (toutes les phases) |
| `-o`, `--output` / `--format` | Sortie et format (json/csv/txt) |
