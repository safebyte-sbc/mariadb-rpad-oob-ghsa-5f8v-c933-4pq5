# MariaDB RPAD(): when a variable changes its character set mid-statement

*A technical analysis of MariaDB GHSA-5f8v-c933-4pq5 (MDEV-41496), and a way to
detect it without triggering the overflow, verified in a Docker lab across ten
MariaDB and three MySQL versions.*

| | |
|---|---|
| **Advisory** | [GHSA-5f8v-c933-4pq5](https://github.com/MariaDB/server/security/advisories/GHSA-5f8v-c933-4pq5), [MDEV-41496](https://jira.mariadb.org/browse/MDEV-41496) |
| **CVE** | none assigned as of 17 Dec 2026 |
| **Vendor** | MariaDB Server |
| **Class** | Out-of-bounds write (CWE-121 per the advisory; a heap block in our build) |
| **Severity** | CVSS 3.1 **9.9** `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` (vendor); remote code execution demonstrated by the reporter |
| **Affected** | 10.11.1–10.11.19, 11.4.1–11.4.13, 11.8.1–11.8.9, 12.3.1–12.3.3, 13.0.1–13.1.1; also 10.6 community and EOL rolling branches (no fix) |
| **Fixed** | 10.11.20, 11.4.14, 11.8.10, 12.3.4, 13.1.2 |
| **Fix commit** | [`a3bc0c4`](https://github.com/MariaDB/server/commit/a3bc0c4aaf2017f8738fb00e64b85d209e913af4) |
| **Not affected** | MySQL 8.0.46, 8.4.13, 9.5.0 (lab-verified) |
| **Detector** | [`main.go`](main.go): Go, single binary |

---

## TL;DR

In MariaDB the character set of an expression is decided when the statement
is prepared. A user variable breaks that rule if the same statement both
reads and reassigns it. `RPAD()` sized its result buffer for the pad
argument's prepare-time charset but padded with the variable's run-time
value. Reassign the variable to a wider multi-byte charset and the padding
runs past the end of the buffer, with content and length chosen by the
attacker. Any account that can log in can do this: no table, no privilege
beyond `USAGE`.

The fix makes the server always convert such a variable to the charset fixed
at prepare time. That conversion can be observed **without** overflowing
anything, by running the same pattern in the narrowing direction. This gives a
conclusive, side-effect-free test that also works on distribution packages
with backported fixes.

---

## 1. Root cause, from the fix

Commit `a3bc0c4` ("MDEV-41496 OOB write with RPAD() crash and multi-byte
charsets and uservar") adds one method:

```cpp
Item *Item_func_user_var::safe_charset_converter(THD *thd, CHARSET_INFO *tocs)
{
  if (const_item())
    return Item::safe_charset_converter(thd, tocs);
  /* always convert, ignore 'conv->safe' as we don't know the charset yet  */
  return new (thd->mem_root) Item_func_conv_charset(thd, this, tocs, 0);
}
```

When `RPAD(str, len, pad)` aggregates its arguments' character sets at
`fix_fields` time, it asks each argument for a converter to the common charset.
Before the fix, a user variable said "no conversion needed" based on its
**current** value. If the statement then reassigned the variable
(`@p := <expr in another charset>`), `RPAD()` received bytes in a charset it
had never planned for. Its result buffer was sized as
`len × mbmaxlen(prepare-time charset)`, and the padding loop copied
`pad` bytes of the run-time charset into it.

The commit message is clear about scope: "Variables that aren't changed in the
same query do not get this unnecessary conversion." The vulnerable pattern
therefore needs a read and a write of the same variable in one statement. The
regression test MariaDB added is exactly that:

```sql
SET @p=_latin1'x';
SELECT RPAD(_latin1'a', 766, @p)>'' FROM DUAL
 WHERE (@p := CONVERT(UNHEX('0034002d') USING ucs2)) IS NOT NULL;
```

A companion commit, `1968ba9` ("fix RPAD(), LPAD() and INSERT() not to mangle
its arguments"), ships in the same releases.

## 2. Lab

Official `mariadb:<version>` and `mysql:<version>` Docker images, run locally
with a USAGE-only account (`CREATE USER 'low'@'%'`, no grants).

| Version | Status |
|---|---|
| MariaDB 10.6.24, 10.11.19, 11.4.13, 11.8.9, 12.3.3 | vulnerable |
| MariaDB 10.11.20, 11.4.14, 11.8.10, 12.3.4, 13.1.2 | fixed |
| MySQL 8.0.46, 8.4.13, 9.5.0 | reference |

## 3. Confirming the overflow (lab only)

The widening direction, with a short pad length so the result stays readable:

```sql
SET @p=_latin1'x';
SELECT HEX(RPAD(_latin1'a', 7, @p)) FROM DUAL
 WHERE (@p := CONVERT(UNHEX('0034002d') USING ucs2)) IS NOT NULL;
```

| Server | Result | Bytes |
|---|---|---|
| MariaDB 10.11.19 | `610034002D0034002D0034002D` | **13 for a 7-byte latin1 result** |
| MariaDB 10.11.20, MySQL 8.0/8.4/9.5 | `61342D342D342D` | 7 |

We then ran `mariadbd` 10.11.19 under Valgrind memcheck and sent MariaDB's own
regression query (pad length 766):

```
Invalid write of size 1
   at memmove
   by Item_func_rpad::val_str(String*)
   by Item_func_octet_length::val_int()
   ...
 Address 0x15dfde68 is 0 bytes after a block of size 792 alloc'd

valgrind: Heap block lo/hi size mismatch: lo = 864, hi = 14636892065890349.
```

`14636892065890349` is `0x0034002D0034002D`: the UCS-2 pad string `"4-4-"`
written over the heap allocator's metadata. The attacker controls both what
gets written and how much. The full trace is in
[`fixtures/valgrind-10.11.19-widening.txt`](fixtures/valgrind-10.11.19-widening.txt).
We do not publish anything beyond this point; the reporter demonstrated code
execution.

## 4. A safe probe: run the same bug the other way round

Reverse the direction. The variable starts as UTF-16 (2–4 bytes per character
at prepare time) and is reassigned to latin1 (1 byte). The buffer is sized for
the wide charset and the padding writes narrow bytes, so **less** is written
than was allocated. On a vulnerable server the narrow bytes still land raw in
a UTF-16 result, and `HEX()` shows it:

```sql
SET @v=_utf16'x';
SELECT HEX(RPAD(_utf16'a', 3, @v)) FROM DUAL WHERE (@v := _latin1'zz') IS NOT NULL;  -- probe
SET @v=_utf16'x';
SELECT HEX(RPAD(_utf16'a', 3, @v)) FROM DUAL WHERE (@v =  _latin1'zz') IS NOT NULL;  -- control
```

| Server | probe | control |
|---|---|---|
| MariaDB 10.6.24, 10.11.19, 11.4.13, 11.8.9, 12.3.3 | `00617A7A` (`a` in UTF-16, then raw `zz`) | `006100780078` |
| MariaDB 10.11.20, 11.4.14, 11.8.10, 12.3.4, 13.1.2 | `0061007A007A` (`azz` in UTF-16) | `006100780078` |
| MySQL 8.0.46, 8.4.13, 9.5.0 | `0061007A007A` | `006100780078` |

The control compares instead of assigning, so it never takes the bug path.
It must return `006100780078` everywhere; if it does not, the result is
inconclusive rather than "fixed".

Under Valgrind on 10.11.19 the probe and control, sent five times each,
produced **0** invalid reads or writes. The server stayed up on every version
tested.

## 5. Detection guidance

* **Authenticated (conclusive).** Use the probe and control above, on one
  session, with any account. `vulnerable` and `patched` are both conclusive,
  whatever the version string says. That matters because Debian, Ubuntu and RHEL
  packages can carry the fix under an older upstream number. Any other
  output is inconclusive.
* **Unauthenticated (version only).** The MySQL-protocol greeting carries the
  upstream version (`5.5.5-10.11.19-MariaDB-...`). Compare it with the fixed
  releases. Treat 10.6 and the EOL rolling branches (11.0–11.3, 11.5–11.7,
  12.0–12.2, 13.0) as affected with no fix. Flag distribution builds as
  "likely" and confirm them with the authenticated test.
* **Exposure.** PR:L means *any* login. Anonymous accounts, default or shared
  application credentials and weak passwords turn this into a remote code
  execution for whoever finds them. Network exposure of 3306 is part of the
  risk.
* **MySQL / Percona.** Not affected. Do not raise findings on them for this
  advisory.
* **Logs.** On a vulnerable server, look in the general or audit log for
  statements that both read and `:=`-assign the same user variable inside
  `RPAD()`/`LPAD()` with a `CONVERT(... USING ucs2|utf16|utf32)`.

## 6. Remediation

Upgrade to 10.11.20, 11.4.14, 11.8.10, 12.3.4, 13.1.2 or later. 10.6 community
users need to move to a maintained branch. The advisory states there is no
workaround. Until you can patch, limit who can log in: remove anonymous
accounts, rotate shared credentials and restrict 3306 to the application hosts.

## 7. Timeline

| Date | Event |
|---|---|
| 30 Oct 2026 | MDEV-41496 resolved (fix commit `a3bc0c4`, 17 Oct) |
| Nov–Dec 2026 | Fixed releases 10.11.20, 11.4.14, 11.8.10, 12.3.4, 13.1.2 |
| 16 Dec 2026 | GHSA-5f8v-c933-4pq5 published |
| 17 Dec 2026 | This analysis and detector |

## 8. Reproducing

```bash
docker run -d --name mdb-vuln  -p 127.0.0.1:33061:3306 -e MARIADB_ROOT_PASSWORD=lab mariadb:10.11.19
docker run -d --name mdb-fixed -p 127.0.0.1:33062:3306 -e MARIADB_ROOT_PASSWORD=lab mariadb:10.11.20
# wait for startup, then:
for p in 33061 33062; do
  docker exec mdb-$([ $p = 33061 ] && echo vuln || echo fixed) \
    mariadb -uroot -plab -e "CREATE USER 'low'@'%' IDENTIFIED BY 'low'"
  MARIADB_PWD=low go run . check -t 127.0.0.1 -P $p -u low
done
```

## References

* MariaDB advisory: https://github.com/MariaDB/server/security/advisories/GHSA-5f8v-c933-4pq5
* MDEV-41496: https://jira.mariadb.org/browse/MDEV-41496
* Fix commit: https://github.com/MariaDB/server/commit/a3bc0c4aaf2017f8738fb00e64b85d209e913af4
* CWE-121: https://cwe.mitre.org/data/definitions/121.html

Credit for the vulnerability goes to its reporter (brosu, via HackerOne), as
listed in the advisory. This writeup covers detection only.
