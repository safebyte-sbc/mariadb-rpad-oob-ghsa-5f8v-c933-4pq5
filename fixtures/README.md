# Fixtures

All results come from official Docker images run locally on 17 Dec 2026, using a
USAGE-only account. No third-party system was contacted.

| File | What |
|---|---|
| `matrix.tsv` | probe / control `HEX()` output per server version |
| `sample-check-10.11.19.json` | `mariadb-rpad-check check --json` against `mariadb:10.11.19` |
| `valgrind-10.11.19-widening.txt` | Valgrind memcheck trace from `mariadbd` 10.11.19 for MariaDB's own MDEV-41496 regression query (widening direction). The safe probe in the same session produced no invalid access. |
