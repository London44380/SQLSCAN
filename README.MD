sqlscan — Automated SQL Injection Scanner

![demo](docs/demo.gif)

For authorized penetration testing, CTF challenges, and security research only.

python3 sqlscan.py -h

New: `--dump-select` lists every table found via UNION and lets you pick which
ones to extract (comma-separated numbers or `all`), instead of `--dump`'s
automatic first-N. Add `--dump-dir ./loot` to save each dumped table as a CSV
file there instead of only printing it:

python3 sqlscan.py -u "http://target.local/page?id=1" --dump-select --dump-dir ./loot
