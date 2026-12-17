dmarc-inspector 0.1.1
Parse DMARC aggregate XML reports into readable tables. Supports gzip, files,
and URLs.

A single-binary CLI that takes a DMARC aggregate report (file path or URL) and
prints a structured summary table. Shows domain, DKIM/SPF alignment results,
disposition, source IPs, and volume counts. Handles gzip-compressed reports
automatically. Essential for anyone running DMARC who needs quick insight
without a dashboard.

  Version:   0.1.1
  Language:  Go
  Platform:  Linux x86-64 (static binary)
  Licence:   MIT
  Manual:    https://labs.stech-sol.com/tools/dmarc-inspector
  Source:    https://github.com/s-tech-labs/dmarc-inspector

FEATURES
  - Parses DMARC aggregate report XML (RFC 7489) from file or URL
  - Automatic gzip decompression for compressed reports
  - Tabular output with domain, DKIM/SPF alignment, disposition, source IPs
  - Lists every record with a total message count; oversized or gzip-bomb
    input is rejected

INSTALL
  curl -LO https://labs.stech-sol.com/downloads/dmarc-inspector/0.1.1/dmarc-inspector_linux_amd64
  chmod +x dmarc-inspector_linux_amd64
  sudo mv dmarc-inspector_linux_amd64 /usr/local/bin/dmarc-inspector

  Check the download against the published SHA-256 checksums:
    curl -LO https://labs.stech-sol.com/downloads/dmarc-inspector/0.1.1/dmarc-inspector_0.1.1_checksums.txt
    sha256sum --check --ignore-missing dmarc-inspector_0.1.1_checksums.txt

USAGE
  dmarc-inspector v0.1.1 — Parse DMARC aggregate XML reports into readable tables. Supports gzip, files, and URLs.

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

REQUIREMENTS
  - None for the binary. Building needs Go 1.24.4 or newer; no third-party
    modules.
  - Dependencies: stdlib only — encoding/xml, net/http, compress/gzip

BUILD FROM SOURCE
  git clone https://github.com/s-tech-labs/dmarc-inspector.git
  cd dmarc-inspector
  CGO_ENABLED=0 go build -trimpath -o dmarc-inspector .
  ./dmarc-inspector --version

TEST
  go test ./...

LICENCE
  MIT. Copyright (c) 2026 S-Tech Solutions. See LICENSE.

---
Part of S-Tech Labs (https://labs.stech-sol.com), the open source side of
S-Tech Solutions (https://stech-sol.com). For work bigger than a small tool,
Corporate IO (https://corporate-io.com) is S-Tech's custom software house.
