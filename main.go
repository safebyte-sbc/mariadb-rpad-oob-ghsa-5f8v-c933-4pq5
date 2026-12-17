// Command mariadb-rpad-check detects MariaDB GHSA-5f8v-c933-4pq5 / MDEV-41496,
// the out-of-bounds write in RPAD() with a character-set-changing user variable.
//
// It never triggers the overflow. The "check" subcommand runs the vulnerable
// code path in the safe (narrowing) direction: the pad variable switches from
// UTF-16 to latin1, so the server writes fewer bytes than it allocated. On an
// unpatched server the latin1 bytes are copied raw into the UTF-16 result,
// which shows up in HEX(); on a patched server the variable is converted and
// the result is well-formed. A control query that does not reassign the
// variable must return the same well-formed value on every server.
//
// The "banner" subcommand needs no credentials: it reads the version from the
// MySQL-protocol greeting and compares it with the fixed releases. That is a
// version-only assessment and cannot see distribution backports.
//
// Exit codes: 0 vulnerable / likely affected, 2 not vulnerable, 1 error or
// inconclusive.
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

const (
	advisory = "GHSA-5f8v-c933-4pq5 (MDEV-41496)"

	// HEX(RPAD(_utf16'a', 3, @v)) where @v becomes _latin1'zz' in the same statement.
	hexVulnerable = "00617A7A"     // latin1 bytes copied raw into a UTF-16 string
	hexPatched    = "0061007A007A" // variable converted to UTF-16 first
	hexControl    = "006100780078" // control: @v read, not reassigned
)

type result struct {
	Target   string `json:"target"`
	Mode     string `json:"mode"`
	Version  string `json:"version,omitempty"`
	Verdict  string `json:"verdict"` // vulnerable | patched | not-affected | likely-affected | unknown | error
	Probe    string `json:"probe_hex,omitempty"`
	Control  string `json:"control_hex,omitempty"`
	Detail   string `json:"detail"`
	Advisory string `json:"advisory"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "check":
		os.Exit(runCheck(os.Args[2:]))
	case "banner":
		os.Exit(runBanner(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `mariadb-rpad-check - detector for MariaDB %s

  check  -t HOST [-P 3306] -u USER [-p PASS] [--tls preferred|true|skip-verify|false] [--json]
         Authenticated, conclusive: runs a safe probe + control on one session.
         Any account works (USAGE privilege is enough). Password can also be
         given in the MARIADB_PWD environment variable.

  banner -t HOST [-P 3306] [--json]
         Unauthenticated, version-only: reads the server greeting.

Exit codes: 0 vulnerable / likely affected, 2 not vulnerable, 1 error or inconclusive.
`, advisory)
}

func commonFlags(fs *flag.FlagSet) (*string, *int, *bool, *time.Duration) {
	host := fs.String("t", "", "target host")
	port := fs.Int("P", 3306, "target port")
	asJSON := fs.Bool("json", false, "print JSON")
	timeout := fs.Duration("timeout", 10*time.Second, "network timeout")
	return host, port, asJSON, timeout
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	host, port, asJSON, timeout := commonFlags(fs)
	user := fs.String("u", "", "user name")
	pass := fs.String("p", "", "password (or MARIADB_PWD)")
	tlsMode := fs.String("tls", "preferred", "TLS mode: preferred, true, skip-verify, false")
	_ = fs.Parse(args)
	if *host == "" || *user == "" {
		usage()
		return 1
	}
	pw := *pass
	if pw == "" {
		pw = os.Getenv("MARIADB_PWD")
	}
	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	r := result{Target: addr, Mode: "check (authenticated, safe probe + control)", Advisory: advisory}

	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr = *user, pw, "tcp", addr
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = *timeout, *timeout, *timeout
	cfg.AllowNativePasswords = true
	cfg.TLSConfig = *tlsMode

	ctx, cancel := context.WithTimeout(context.Background(), 4**timeout)
	defer cancel()

	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return finish(r, "error", "bad connection settings: "+err.Error(), *asJSON)
	}
	defer db.Close()
	conn, err := db.Conn(ctx) // user variables are per session: keep one connection
	if err != nil {
		return finish(r, "error", "connect/login failed: "+err.Error(), *asJSON)
	}
	defer conn.Close()

	if err := conn.QueryRowContext(ctx, "SELECT VERSION()").Scan(&r.Version); err != nil {
		return finish(r, "error", "SELECT VERSION() failed: "+err.Error(), *asJSON)
	}
	if !strings.Contains(r.Version, "MariaDB") {
		return finish(r, "not-affected", "not MariaDB (MySQL and Percona do not share this code path); nothing else was sent", *asJSON)
	}

	v := "@rpadchk_" + randHex(8)
	r.Probe, err = rpad(ctx, conn, v, ":=")
	if err != nil {
		return finish(r, "unknown", "probe query failed: "+err.Error(), *asJSON)
	}
	r.Control, err = rpad(ctx, conn, v, "=")
	if err != nil {
		return finish(r, "unknown", "control query failed: "+err.Error(), *asJSON)
	}

	switch {
	case r.Control != hexControl:
		return finish(r, "unknown", "control returned an unexpected value; no conclusion", *asJSON)
	case r.Probe == hexVulnerable:
		return finish(r, "vulnerable", "RPAD() used the pad variable with a charset different from the one its buffer was sized for (fix for MDEV-41496 missing). Upgrade to 10.11.20 / 11.4.14 / 11.8.10 / 12.3.4 / 13.1.2 or later.", *asJSON)
	case r.Probe == hexPatched:
		return finish(r, "patched", "the reassigned variable is converted before padding (fix present, whatever the version string says)", *asJSON)
	default:
		return finish(r, "unknown", "probe returned an unexpected value; no conclusion", *asJSON)
	}
}

// rpad runs SET + the RPAD statement. op ":=" reassigns the variable in the
// same statement (probe), "=" only compares it (control).
func rpad(ctx context.Context, conn *sql.Conn, v, op string) (string, error) {
	if _, err := conn.ExecContext(ctx, "SET "+v+"=_utf16'x'"); err != nil {
		return "", err
	}
	q := "SELECT HEX(RPAD(_utf16'a', 3, " + v + ")) FROM DUAL WHERE (" + v + " " + op + " _latin1'zz') IS NOT NULL"
	var out sql.NullString
	if err := conn.QueryRowContext(ctx, q).Scan(&out); err != nil {
		return "", err
	}
	if !out.Valid {
		return "", errors.New("NULL result")
	}
	return strings.ToUpper(out.String), nil
}

func runBanner(args []string) int {
	fs := flag.NewFlagSet("banner", flag.ExitOnError)
	host, port, asJSON, timeout := commonFlags(fs)
	_ = fs.Parse(args)
	if *host == "" {
		usage()
		return 1
	}
	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	r := result{Target: addr, Mode: "banner (unauthenticated, version only)", Advisory: advisory}

	ver, err := greeting(addr, *timeout)
	if err != nil {
		return finish(r, "error", err.Error(), *asJSON)
	}
	r.Version = ver
	verdict, detail := assessVersion(ver)
	return finish(r, verdict, detail, *asJSON)
}

// greeting reads the server version string from the MySQL-protocol initial
// handshake packet. Nothing is sent to the server.
func greeting(addr string, timeout time.Duration) (string, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", fmt.Errorf("connect: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return "", fmt.Errorf("no greeting: %w", err)
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n < 2 || n > 1<<16 {
		return "", errors.New("not a MySQL-protocol greeting")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return "", fmt.Errorf("short greeting: %w", err)
	}
	if body[0] == 0xff {
		return "", errors.New("server refused the connection before the greeting (host not allowed or too many connections)")
	}
	if body[0] != 0x0a {
		return "", fmt.Errorf("unexpected protocol version 0x%02x", body[0])
	}
	end := strings.IndexByte(string(body[1:]), 0)
	if end < 0 {
		return "", errors.New("malformed greeting")
	}
	return string(body[1 : 1+end]), nil
}

var verRE = regexp.MustCompile(`(?:^5\.5\.5-)?(\d+)\.(\d+)\.(\d+)-MariaDB`)

// fixedIn maps a release branch to its first fixed patch release.
var fixedIn = map[[2]int]int{
	{10, 11}: 20,
	{11, 4}:  14,
	{11, 8}:  10,
	{12, 3}:  4,
	{13, 1}:  2,
}

func assessVersion(ver string) (string, string) {
	m := verRE.FindStringSubmatch(ver)
	if m == nil {
		if strings.Contains(strings.ToLower(ver), "mariadb") {
			return "unknown", "MariaDB, but the version string could not be parsed"
		}
		return "not-affected", "not MariaDB according to the greeting (MySQL and Percona are not affected)"
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	pat, _ := strconv.Atoi(m[3])
	const caveat = " Version-only: a distribution package may carry the fix under an older upstream version; run 'check' with any account for a conclusive answer."
	if fix, ok := fixedIn[[2]int{maj, min}]; ok {
		if pat >= fix {
			return "patched", fmt.Sprintf("%d.%d.%d is at or above the fixed release %d.%d.%d", maj, min, pat, maj, min, fix)
		}
		return "likely-affected", fmt.Sprintf("%d.%d.%d is below the fixed release %d.%d.%d.%s", maj, min, pat, maj, min, fix, caveat)
	}
	if maj > 13 || (maj == 13 && min > 1) {
		return "patched", "branch released after the fix"
	}
	return "likely-affected", fmt.Sprintf("branch %d.%d received no community fix (end of life or not listed); upgrade to a maintained fixed release.%s", maj, min, caveat)
}

func finish(r result, verdict, detail string, asJSON bool) int {
	r.Verdict, r.Detail = verdict, detail
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
	} else {
		fmt.Printf("target   %s\nmode     %s\n", r.Target, r.Mode)
		if r.Version != "" {
			fmt.Printf("version  %s\n", r.Version)
		}
		if r.Probe != "" || r.Control != "" {
			fmt.Printf("probe    %s\ncontrol  %s\n", r.Probe, r.Control)
		}
		fmt.Printf("verdict  %s\ndetail   %s\n", strings.ToUpper(r.Verdict), r.Detail)
	}
	switch verdict {
	case "vulnerable", "likely-affected":
		return 0
	case "patched", "not-affected":
		return 2
	default:
		return 1
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}
