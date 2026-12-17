// Tests for dmarc-inspector: command line, help and version output, and reading reports from files, gzip and local URLs, with size limits and safe output.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// sampleReport is a small but complete aggregate report with two records.
const sampleReport = `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <report_id>17000000001234567890</report_id>
    <date_range>
      <begin>1700000000</begin>
      <end>1700086399</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>example.com</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>reject</p>
    <sp>quarantine</sp>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>192.0.2.1</source_ip>
      <count>5</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.com</header_from>
    </identifiers>
    <auth_results>
      <dkim><domain>example.com</domain><result>pass</result></dkim>
      <spf><domain>example.com</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>198.51.100.7</source_ip>
      <count>12</count>
      <policy_evaluated>
        <disposition>reject</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.com</header_from>
    </identifiers>
    <auth_results>
      <spf><domain>spoofer.example</domain><result>fail</result></spf>
    </auth_results>
  </record>
</feedback>
`

// runCLI runs the tool in-process, exactly as the binary would with args.
func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func assertContains(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("output does not contain %q:\n%s", want, got)
		}
	}
}

// assertSampleTable checks the summary that sampleReport should produce.
func assertSampleTable(t *testing.T, out string) {
	t.Helper()
	assertContains(t, out,
		"DMARC Aggregate Report",
		"Organization: google.com",
		"Report ID: 17000000001234567890",
		"Domain: example.com",
		"Policy: reject (subdomain: quarantine, pct: 100%)",
		"Period: 2023-11-14 22:13:20 - 2023-11-15 22:13:19 UTC",
		"Domain        DKIM Result   SPF Result   Disposition   Source IP      Count",
		"example.com   pass          pass         none          192.0.2.1      5",
		"example.com   fail          fail         reject        198.51.100.7   12",
		"Total records: 2, Total messages: 17",
	)
}

// wantBanner is the exact output of dmarc-inspector --version.
const wantBanner = `==> S-Tech Labs / dmarc-inspector v0.1.1 <==

  Description:  Parse DMARC aggregate XML reports into readable tables. Supports gzip, files, and URLs.
  Repo:         https://github.com/s-tech-labs/dmarc-inspector
  License:      MIT
  Copyright:    (c) 2026 S-Tech Solutions — https://stech-sol.com

  Part of S-Tech Labs — https://labs.stech-sol.com
`

// dmarc-inspector --version (or -V) prints the licence banner and exits 0.
func TestVersionFlags(t *testing.T) {
	if Version != "v0.1.1" {
		t.Fatalf("Version = %q, want v0.1.1", Version)
	}
	for _, flag := range []string{"--version", "-V"} {
		code, out, errOut := runCLI(t, flag)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit code = %d, stderr = %q; want 0 and no stderr", flag, code, errOut)
		}
		if out != wantBanner {
			t.Errorf("%s printed:\n%s\nwant:\n%s", flag, out, wantBanner)
		}
	}
}

// dmarc-inspector --help (or -h) lists every option with its short form, the examples
// from the website and the exit codes, in the house layout.
func TestHelpFlags(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		code, out, errOut := runCLI(t, flag)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit code = %d, stderr = %q; want 0 and no stderr", flag, code, errOut)
		}
		first := "dmarc-inspector v0.1.1 — Parse DMARC aggregate XML reports into readable tables. Supports gzip, files, and URLs.\n\n"
		if !strings.HasPrefix(out, first) {
			t.Errorf("%s: help does not start with %q:\n%s", flag, first, out)
		}
		for _, want := range []string{
			"\nUsage:\n  ",
			"\nOptions:\n",
			"\n  -V, --version ",
			"\n  -f, --file ",
			"\n      --url ",
			"\n  -h, --help ",
			"\nExamples:\n",
			"\n  dmarc-inspector --file report.xml.gz\n",
			"\n  dmarc-inspector https://example.com/report.xml.gz\n",
			"\nExit status:\n",
			"\n  2  Usage error (bad option or argument)\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: help does not contain %q:\n%s", flag, want, out)
			}
		}
		last := 0
		for _, section := range []string{"\nUsage:\n", "\nOptions:\n", "\nExamples:\n", "\nExit status:\n", "\nManual: "} {
			i := strings.Index(out, section)
			if i < last {
				t.Errorf("%s: section %q is missing or out of order", flag, strings.TrimSpace(section))
			}
			last = i
		}
		if !strings.HasSuffix(out, "\n\nManual: https://labs.stech-sol.com/tools/dmarc-inspector\n") {
			t.Errorf("%s: help does not end with the Manual line:\n%s", flag, out)
		}
	}
}

// Mistakes on the command line print "dmarc-inspector: <message>" and a hint on
// stderr, nothing on stdout, and exit 2.
func TestUsageErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--nope"}, "unknown option --nope"},
		{[]string{"-x"}, "unknown option -x"},
		{[]string{"--file"}, "option --file needs a value"},
		{[]string{"-f"}, "option -f needs a value"},
		{[]string{"--url"}, "option --url needs a value"},
		{[]string{"--version=maybe"}, `invalid value "maybe" for --version`},
		{[]string{}, "provide a file path or URL to a DMARC aggregate report"},
		{[]string{"a.xml", "b.xml"}, "provide exactly one report"},
		{[]string{"--file", "a.xml", "b.xml"}, "provide exactly one report"},
		{[]string{"--file", "a.xml", "--url", "https://example.com/r.xml"}, "--file and --url cannot be used together"},
	} {
		code, out, errOut := runCLI(t, tc.args...)
		if code != 2 {
			t.Errorf("%q: exit code = %d, want 2", tc.args, code)
		}
		if out != "" {
			t.Errorf("%q: unexpected stdout %q", tc.args, out)
		}
		want := "dmarc-inspector: " + tc.want
		if !strings.HasPrefix(errOut, want) || !strings.HasSuffix(errOut, "\nRun 'dmarc-inspector --help' for usage.\n") {
			t.Errorf("%q: stderr = %q, want %q and the --help hint", tc.args, errOut, want)
		}
	}
}

// flagMessage words the flag package's errors with the documented spelling.
func TestFlagMessage(t *testing.T) {
	for in, want := range map[string]string{
		"flag provided but not defined: -nope":                 "unknown option --nope",
		"flag provided but not defined: -n":                    "unknown option -n",
		"flag needs an argument: -x":                           "option -x needs a value",
		"bad flag syntax: ---x":                                "invalid option ---x",
		`invalid value "x" for flag -count: parse error`:       `invalid value "x" for --count`,
		`invalid value "9e99" for flag -n: value out of range`: `invalid value "9e99" for -n: value out of range`,
		`invalid boolean value "2" for -q: parse error`:        `invalid value "2" for -q`,
		`invalid value "a: for flag -b" for flag -c: bad`:      `invalid value "a: for flag -b" for -c: bad`,
		"something else":                                       "something else",
	} {
		if got := flagMessage(errors.New(in)); got != want {
			t.Errorf("flagMessage(%q) = %q, want %q", in, got, want)
		}
	}
}

// dmarc-inspector --file report.xml
func TestFileFlagPlainXML(t *testing.T) {
	path := writeFile(t, "report.xml", []byte(sampleReport))
	code, out, errOut := runCLI(t, "--file", path)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertSampleTable(t, out)
}

// dmarc-inspector --file report.xml.gz (gzip is detected automatically)
func TestFileFlagGzip(t *testing.T) {
	path := writeFile(t, "report.xml.gz", gzipBytes(t, []byte(sampleReport)))
	code, out, errOut := runCLI(t, "--file", path)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertSampleTable(t, out)
}

// dmarc-inspector -f report.xml.gz
func TestShortFileFlag(t *testing.T) {
	path := writeFile(t, "report.xml.gz", gzipBytes(t, []byte(sampleReport)))
	code, out, errOut := runCLI(t, "-f", path)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertSampleTable(t, out)
}

// dmarc-inspector report.xml (a plain path argument)
func TestPositionalPath(t *testing.T) {
	path := writeFile(t, "report.xml", []byte(sampleReport))
	code, out, errOut := runCLI(t, path)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertSampleTable(t, out)
}

func TestMissingFile(t *testing.T) {
	code, _, errOut := runCLI(t, "--file", filepath.Join(t.TempDir(), "missing.xml"))
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	assertContains(t, errOut, "failed to open file")
}

// reportServer serves the sample report as plain XML and as gzip, and counts
// requests so tests can check that a URL is fetched only once.
func reportServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	gz := gzipBytes(t, []byte(sampleReport))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/report.xml":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(sampleReport))
		case "/report.xml.gz":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(gz)
		case "/moved":
			http.Redirect(w, r, "/report.xml.gz", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// dmarc-inspector https://example.com/report.xml.gz
func TestURLArgumentGzip(t *testing.T) {
	srv, hits := reportServer(t)
	code, out, errOut := runCLI(t, srv.URL+"/report.xml.gz")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertSampleTable(t, out)
	if n := hits.Load(); n != 1 {
		t.Errorf("server was hit %d times, want 1", n)
	}
}

// dmarc-inspector --url https://example.com/report.xml
func TestURLFlagPlainIsFetchedOnce(t *testing.T) {
	srv, hits := reportServer(t)
	code, out, errOut := runCLI(t, "--url", srv.URL+"/report.xml")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertSampleTable(t, out)
	if n := hits.Load(); n != 1 {
		t.Errorf("server was hit %d times, want 1", n)
	}
}

func TestURLFollowsRedirect(t *testing.T) {
	srv, _ := reportServer(t)
	code, out, errOut := runCLI(t, srv.URL+"/moved")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertSampleTable(t, out)
}

func TestURLHTTPErrorStatus(t *testing.T) {
	srv, _ := reportServer(t)
	code, out, errOut := runCLI(t, srv.URL+"/missing.xml")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if out != "" {
		t.Errorf("expected no stdout, got %q", out)
	}
	assertContains(t, errOut, "HTTP 404")
}

func TestURLFlagRejectsOtherSchemes(t *testing.T) {
	for _, u := range []string{"file:///etc/passwd", "ftp://example.com/report.xml", "report.xml"} {
		code, _, errOut := runCLI(t, "--url", u)
		if code != 1 {
			t.Errorf("--url %s: exit code = %d, want 1", u, code)
		}
		assertContains(t, errOut, "only http and https")
	}
}

func TestURLTooManyRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	defer srv.Close()
	code, _, errOut := runCLI(t, srv.URL+"/loop")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	assertContains(t, errOut, "redirects")
}

func withLimit(t *testing.T, n int64) {
	t.Helper()
	old := maxReportBytes
	maxReportBytes = n
	t.Cleanup(func() { maxReportBytes = old })
}

func TestGzipBombIsRejected(t *testing.T) {
	withLimit(t, 64<<10)
	// 8 MiB of zeros compresses to a few KiB.
	bomb := gzipBytes(t, make([]byte, 8<<20))
	path := writeFile(t, "bomb.xml.gz", bomb)
	code, _, errOut := runCLI(t, "--file", path)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	assertContains(t, errOut, "larger than")
}

func TestOversizedDownloadIsRejected(t *testing.T) {
	withLimit(t, 64<<10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("<a/>"), 1<<16))
	}))
	defer srv.Close()
	code, _, errOut := runCLI(t, srv.URL)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	assertContains(t, errOut, "larger than")
}

func TestEntityExpansionIsNotPerformed(t *testing.T) {
	bomb := `<?xml version="1.0"?>
<!DOCTYPE feedback [
  <!ENTITY a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
  <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
  <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
  <!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">
]>
<feedback><report_metadata><org_name>&d;</org_name></report_metadata></feedback>`
	path := writeFile(t, "laughs.xml", []byte(bomb))
	start := time.Now()
	code, _, errOut := runCLI(t, path)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (entities must not be expanded)", code)
	}
	assertContains(t, errOut, "Error parsing XML")
	if time.Since(start) > 5*time.Second {
		t.Errorf("parsing took too long: %v", time.Since(start))
	}
}

func TestInvalidXML(t *testing.T) {
	path := writeFile(t, "broken.xml", []byte(`<?xml version="1.0"?><feedback><broken></feedback>`))
	code, _, errOut := runCLI(t, path)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	assertContains(t, errOut, "Error parsing XML")
}

func TestNonReportDocumentIsRejected(t *testing.T) {
	path := writeFile(t, "page.html", []byte(`<html><body>Not found</body></html>`))
	code, _, errOut := runCLI(t, path)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	assertContains(t, errOut, "expected element type <feedback>")
}

func TestEmptyReport(t *testing.T) {
	path := writeFile(t, "empty.xml", []byte(`<?xml version="1.0"?><feedback></feedback>`))
	code, out, errOut := runCLI(t, path)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertContains(t, out, "Total records: 0, Total messages: 0")
}

func TestPolicyDefaults(t *testing.T) {
	// Without <sp> and <pct>, RFC 7489 says sp = p and pct = 100.
	xml := `<feedback><policy_published><domain>example.org</domain><p>quarantine</p></policy_published></feedback>`
	path := writeFile(t, "defaults.xml", []byte(xml))
	code, out, errOut := runCLI(t, path)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertContains(t, out, "Policy: quarantine (subdomain: quarantine, pct: 100%)")
}

func TestControlCharactersAreNotPrinted(t *testing.T) {
	// Report fields are untrusted; tabs, newlines and C1 controls must not
	// reach the terminal or break the table.
	xml := `<feedback><report_metadata><org_name>Evil&#x9;Org&#x85;&#x9b;31m</org_name></report_metadata>` +
		`<record><row><source_ip>192.0.2.9&#xA;fake</source_ip><count>1</count></row></record></feedback>`
	path := writeFile(t, "ctl.xml", []byte(xml))
	code, out, errOut := runCLI(t, path)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertContains(t, out, "Organization: Evil Org  31m", "192.0.2.9 fake")
	if strings.ContainsAny(out, "\u0085\u009b\t") {
		t.Errorf("output contains control characters: %q", out)
	}
}
