// dmarc-inspector — Parse DMARC aggregate XML reports into readable tables. Supports gzip, files, and URLs.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT
// https://github.com/s-tech-labs/dmarc-inspector · https://labs.stech-sol.com/tools/dmarc-inspector

// Command dmarc-inspector prints a DMARC aggregate report (RFC 7489) from a
// file or URL as a readable table.
package main

import (
	"bufio"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
)

const (
	toolName    = "dmarc-inspector"
	description = "Parse DMARC aggregate XML reports into readable tables. Supports gzip, files, and URLs."
)

// Version is the release version; the banner and help are built from it.
var Version = "v0.1.1"

// maxReportBytes caps the size of the (decompressed) XML that is read into
// memory, so a gzip bomb or an endless stream cannot exhaust memory.
var maxReportBytes int64 = 128 << 20

const (
	fetchTimeout = 30 * time.Second
	maxRedirects = 5
)

// DMARC XML structures
type Feedback struct {
	XMLName        xml.Name `xml:"feedback"`
	ReportMetadata struct {
		OrgName      string `xml:"org_name"`
		Email        string `xml:"email"`
		ExtraContact string `xml:"extra_contact"`
		ReportID     string `xml:"report_id"`
		DateRange    struct {
			Begin int64 `xml:"begin"`
			End   int64 `xml:"end"`
		} `xml:"date_range"`
	} `xml:"report_metadata"`
	PolicyPublished struct {
		Domain string `xml:"domain"`
		ADKIM  string `xml:"adkim"`
		ASPF   string `xml:"aspf"`
		P      string `xml:"p"`
		SP     string `xml:"sp"`
		Pct    *int   `xml:"pct"`
	} `xml:"policy_published"`
	Records []Record `xml:"record"`
}

type Record struct {
	Row struct {
		SourceIP        string `xml:"source_ip"`
		Count           int    `xml:"count"`
		PolicyEvaluated struct {
			Disposition string `xml:"disposition"`
			DKIM        string `xml:"dkim"`
			SPF         string `xml:"spf"`
		} `xml:"policy_evaluated"`
	} `xml:"row"`
	Identifiers struct {
		HeaderFrom string `xml:"header_from"`
		EnvelopeTo string `xml:"envelope_to"`
	} `xml:"identifiers"`
	AuthResults struct {
		DKIM []struct {
			Domain string `xml:"domain"`
			Result string `xml:"result"`
		} `xml:"dkim"`
		SPF []struct {
			Domain string `xml:"domain"`
			Result string `xml:"result"`
		} `xml:"spf"`
	} `xml:"auth_results"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	// run prints help and errors itself, in the house format.
	fs.SetOutput(io.Discard)
	var showVersion bool
	fs.BoolVar(&showVersion, "version", false, "Show version and license")
	fs.BoolVar(&showVersion, "V", false, "Show version and license (shorthand)")
	var filePath string
	fs.StringVar(&filePath, "file", "", "Path to DMARC aggregate report XML file (may be gzipped)")
	fs.StringVar(&filePath, "f", "", "Path to DMARC aggregate report XML file (shorthand)")
	var urlStr string
	fs.StringVar(&urlStr, "url", "", "http(s) URL of a DMARC aggregate report XML file (may be gzipped)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printHelp(stdout)
			return 0
		}
		return usageError(stderr, "%s", flagMessage(err))
	}

	if showVersion {
		printVersion(stdout)
		return 0
	}

	var source string
	var isURL bool
	switch {
	case fs.NArg() > 1 || (fs.NArg() == 1 && (filePath != "" || urlStr != "")):
		return usageError(stderr, "provide exactly one report")
	case filePath != "" && urlStr != "":
		return usageError(stderr, "--file and --url cannot be used together")
	case filePath != "":
		source = filePath
	case urlStr != "":
		source, isURL = urlStr, true
	case fs.NArg() == 1:
		source = fs.Arg(0)
		isURL = hasHTTPScheme(source)
	default:
		return usageError(stderr, "provide a file path or URL to a DMARC aggregate report")
	}

	data, err := readReport(source, isURL)
	if err != nil {
		fmt.Fprintf(stderr, "Error reading report: %v\n", err)
		return 1
	}

	feedback, err := parseReport(data)
	if err != nil {
		fmt.Fprintf(stderr, "Error parsing XML: %v\n", err)
		return 1
	}

	printReport(stdout, feedback)
	return 0
}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "==> S-Tech Labs / %s %s <==\n\n", toolName, Version)
	fmt.Fprintf(w, "  Description:  %s\n", description)
	fmt.Fprintf(w, "  Repo:         https://github.com/s-tech-labs/%s\n", toolName)
	fmt.Fprintln(w, "  License:      MIT")
	fmt.Fprintln(w, "  Copyright:    (c) 2026 S-Tech Solutions — https://stech-sol.com")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  Part of S-Tech Labs — https://labs.stech-sol.com")
}

// helpText is printed by --help after the "dmarc-inspector vX.Y.Z — ..." line.
const helpText = `
Usage:
  dmarc-inspector <FILE|URL>
  dmarc-inspector --file <FILE>
  dmarc-inspector --url <URL>

Options:
  -f, --file <FILE>   Path to a DMARC aggregate report XML file
      --url <URL>     HTTP(S) URL of a report (a bare URL argument also works)
  -h, --help          Show this help and exit
  -V, --version       Show version and licence and exit

Examples:
  dmarc-inspector --file report.xml.gz
  dmarc-inspector https://example.com/report.xml.gz
  dmarc-inspector -f report.xml
  dmarc-inspector --url https://example.com/report.xml

Notes:
  Gzip-compressed reports are detected and decompressed automatically.
  Reports larger than 128 MiB after decompression are rejected. Downloads
  time out after 30 seconds and follow at most 5 redirects.

Exit status:
  0  Report printed
  1  The report could not be read, fetched or parsed
  2  Usage error (bad option or argument)

Manual: https://labs.stech-sol.com/tools/dmarc-inspector
`

func printHelp(w io.Writer) {
	fmt.Fprintf(w, "%s %s — %s\n", toolName, Version, description)
	_, _ = io.WriteString(w, helpText)
}

// usageError reports a mistake on the command line and returns exit status 2.
func usageError(w io.Writer, format string, a ...any) int {
	fmt.Fprintf(w, "%s: %s\n", toolName, fmt.Sprintf(format, a...))
	fmt.Fprintf(w, "Run '%s --help' for usage.\n", toolName)
	return 2
}

// flagMessage restates an error from the flag package with the option
// spelt the way it is documented ("--long" or "-x").
func flagMessage(err error) string {
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok {
		return "unknown option " + optionName(name)
	}
	if name, ok := strings.CutPrefix(msg, "flag needs an argument: -"); ok {
		return "option " + optionName(name) + " needs a value"
	}
	if arg, ok := strings.CutPrefix(msg, "bad flag syntax: "); ok {
		return "invalid option " + arg
	}
	// The flag package words a rejected value in one of two ways:
	//   invalid value "x" for flag -name: detail
	//   invalid boolean value "x" for -name: detail
	for _, prefix := range []string{"invalid value ", "invalid boolean value "} {
		rest, ok := strings.CutPrefix(msg, prefix)
		if !ok {
			continue
		}
		value, qerr := strconv.QuotedPrefix(rest)
		if qerr != nil {
			break
		}
		rest, ok = strings.CutPrefix(rest[len(value):], " for ")
		if !ok {
			break
		}
		rest = strings.TrimPrefix(strings.TrimPrefix(rest, "flag "), "-")
		name, detail, ok := strings.Cut(rest, ": ")
		if !ok {
			break
		}
		msg = "invalid value " + value + " for " + optionName(name)
		if detail != "parse error" {
			msg += ": " + detail
		}
		return msg
	}
	return msg
}

func optionName(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

func hasHTTPScheme(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// readReport reads a report from a local file or an http(s) URL and returns
// the XML, decompressing it first when it is gzip-compressed.
func readReport(source string, isURL bool) ([]byte, error) {
	var r io.Reader
	if isURL {
		body, err := fetch(source)
		if err != nil {
			return nil, err
		}
		defer body.Close()
		r = body
	} else {
		f, err := os.Open(source)
		if err != nil {
			return nil, fmt.Errorf("failed to open file: %w", err)
		}
		defer f.Close()
		r = f
	}
	return decodeReport(r)
}

// decodeReport detects gzip by its magic bytes, so the source is read once.
func decodeReport(r io.Reader) ([]byte, error) {
	br := bufio.NewReader(r)
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("invalid gzip data: %w", err)
		}
		defer gz.Close()
		return readLimited(gz)
	}
	return readLimited(br)
}

func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxReportBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxReportBytes {
		return nil, fmt.Errorf("report is larger than the %d byte limit", maxReportBytes)
	}
	return data, nil
}

func fetch(rawURL string) (io.ReadCloser, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid URL %q: only http and https URLs are supported", rawURL)
	}

	client := &http.Client{
		Timeout: fetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("refusing redirect to %q", req.URL.Scheme)
			}
			return nil
		},
	}
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	req.Header.Set("User-Agent", "dmarc-inspector/"+strings.TrimPrefix(Version, "v"))

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch URL: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("failed to fetch URL: HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// parseReport decodes aggregate report XML. encoding/xml does not expand
// DTD-declared entities, so entity-expansion ("billion laughs") input fails
// to parse instead of growing in memory.
func parseReport(data []byte) (Feedback, error) {
	var feedback Feedback
	err := xml.Unmarshal(data, &feedback)
	return feedback, err
}

// clean makes report text safe to print in a terminal table: control
// characters (including tabs, newlines and C1 escape codes) become spaces.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
}

func printReport(w io.Writer, f Feedback) {
	begin := time.Unix(f.ReportMetadata.DateRange.Begin, 0).UTC()
	end := time.Unix(f.ReportMetadata.DateRange.End, 0).UTC()

	// RFC 7489: sp defaults to p, and pct defaults to 100.
	policy := clean(f.PolicyPublished.P)
	subPolicy := clean(f.PolicyPublished.SP)
	if subPolicy == "" {
		subPolicy = policy
	}
	pct := 100
	if f.PolicyPublished.Pct != nil {
		pct = *f.PolicyPublished.Pct
	}

	fmt.Fprintf(w, "DMARC Aggregate Report\n")
	fmt.Fprintf(w, "Organization: %s\n", clean(f.ReportMetadata.OrgName))
	fmt.Fprintf(w, "Report ID: %s\n", clean(f.ReportMetadata.ReportID))
	fmt.Fprintf(w, "Domain: %s\n", clean(f.PolicyPublished.Domain))
	fmt.Fprintf(w, "Policy: %s (subdomain: %s, pct: %d%%)\n", policy, subPolicy, pct)
	fmt.Fprintf(w, "Period: %s - %s UTC\n", begin.Format("2006-01-02 15:04:05"), end.Format("2006-01-02 15:04:05"))
	fmt.Fprintln(w)

	tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
	fmt.Fprintf(tw, "Domain\tDKIM Result\tSPF Result\tDisposition\tSource IP\tCount\n")
	fmt.Fprintf(tw, "------\t-----------\t----------\t-----------\t---------\t-----\n")

	var total int
	for _, rec := range f.Records {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\n",
			clean(rec.Identifiers.HeaderFrom),
			clean(rec.Row.PolicyEvaluated.DKIM),
			clean(rec.Row.PolicyEvaluated.SPF),
			clean(rec.Row.PolicyEvaluated.Disposition),
			clean(rec.Row.SourceIP),
			rec.Row.Count)
		total += rec.Row.Count
	}
	tw.Flush()

	fmt.Fprintf(w, "\nTotal records: %d, Total messages: %d\n", len(f.Records), total)
}
