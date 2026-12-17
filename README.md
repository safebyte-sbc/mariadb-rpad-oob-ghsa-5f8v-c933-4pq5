# MariaDB RPAD() out-of-bounds write — GHSA-5f8v-c933-4pq5 / MDEV-41496

Safe detector and technical writeup for the MariaDB Server out-of-bounds write
in `RPAD()` with a character-set-changing user variable (vendor CVSS 3.1
**9.9**, CWE-121, no CVE assigned yet). The bug was verified in a ten-version
Docker lab (five vulnerable, five fixed) plus MySQL 8.0, 8.4 and 9.5, which are not
affected.

## Contents

| File | What |
|---|---|
| [`writeup.md`](writeup.md) | Root cause from the fix commit, the safe probe, lab matrix, Valgrind evidence, detection guidance |
| [`main.go`](main.go) | Go detector, single static binary: `check` (authenticated, conclusive) and `banner` (unauthenticated, version only) |
| [`fixtures/`](fixtures/) | Lab results per version and the Valgrind trace of the real overflow |

## Quick start

```bash
git clone https://github.com/safebyte-sbc/mariadb-rpad-oob-ghsa-5f8v-c933-4pq5
cd mariadb-rpad-oob-ghsa-5f8v-c933-4pq5 && CGO_ENABLED=0 go build -o mariadb-rpad-check .
# (go install ...@latest also works; the binary is then named after the repository)

# Conclusive: any account works, USAGE privilege is enough
MARIADB_PWD='secret' ./mariadb-rpad-check check -t db.example.internal -u app_ro

# No credentials: version from the server greeting (cannot see distro backports)
./mariadb-rpad-check banner -t db.example.internal
```

Exit codes: `0` vulnerable / likely affected, `2` not vulnerable, `1` error or
inconclusive. `--json` prints a machine-readable result.

## One-line summary

On unpatched MariaDB, a user variable that is read as the pad string of
`RPAD()` and reassigned to a wider character set **in the same statement**
makes the server pad a buffer sized for the old charset with bytes of the new
one: an authenticated user writes attacker-controlled bytes past the end of a
heap buffer. Fixed in **10.11.20, 11.4.14, 11.8.10, 12.3.4, 13.1.2**; 10.6
community and the end-of-life rolling branches have no fix.

## How the detector stays safe

`check` runs the same code path in the **opposite, narrowing direction** (the
variable switches from UTF-16 to latin1), so the server writes fewer bytes
than it allocated. On an unpatched server the latin1 bytes are copied raw into
the UTF-16 result, which `HEX()` makes visible:

| Server | probe | control |
|---|---|---|
| vulnerable | `00617A7A` | `006100780078` |
| fixed, and MySQL | `0061007A007A` | `006100780078` |

Under Valgrind memcheck the probe produces **zero** invalid memory accesses on
a vulnerable 10.11.19, while MariaDB's own regression query for this bug
(widening direction) produces an invalid write in `Item_func_rpad::val_str`
and crashes the server. The detector never sends the widening form. It sends
two `SET` statements on a session-private variable and two `SELECT`s, and it
writes nothing to any table.

Because it tests behaviour, not the version string, `check` gives the right
answer on distribution packages that backport the fix under an old upstream
version.

## Detection in Atlas Scanner

The same safe probe and control are built into
[Atlas Scanner](https://www.safebyte.io/en/atlas/), SafeByte's on-premises
vulnerability scanner, from the next release (1.2.16). When the scan obtains a
working MariaDB login (default, weak or listed credentials), Atlas runs the
test on that session. It reports a confirmed finding on vulnerable servers and
a conclusive clean result on patched ones, including distribution packages
with backported fixes.

## Responsible use

This tool is published for defenders and authorised testers. Use it to confirm
exposure, validate patching and build detections for a vulnerability the vendor
has already fixed and disclosed (MariaDB advisory GHSA-5f8v-c933-4pq5,
16 Dec 2026). Run it only against systems you own or are explicitly authorised
to test. It contains no exploit: it neither triggers the overflow nor brute-forces
credentials. No client or third-party data is included; all results come from
the local lab described in the [writeup](writeup.md).

Published by [SafeByte Consulting](https://www.safebyte.io).
