package importer

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// CSV limits. A few thousand servers is the target fleet size; 10,000
// rows leaves room while keeping one preview a manageable JSON document.
const (
	MaxCSVBytes = 5 << 20
	MaxCSVRows  = 10000
)

// csvColumns are the recognised header names. Order in the file does not
// matter; only name or address is required.
var csvColumns = []string{"name", "address", "port", "os_family", "transports", "credential", "groups", "tags"}

// CSVTemplate is the downloadable starting point. Lines starting with #
// are comments, so the examples can stay in the file harmlessly.
const CSVTemplate = "# Patchwright server import. Lines starting with # are ignored.\r\n" +
	"# Columns: name and/or address are required; everything else is optional.\r\n" +
	"#   port        blank = transport default (SSH 22, WinRM 5986)\r\n" +
	"#   os_family   linux | windows (picks default transports when transports is blank)\r\n" +
	"#   transports  ssh;winrm;agent in order of preference\r\n" +
	"#   credential  name of an existing credential\r\n" +
	"#   groups      group names separated by ; (create_groups creates missing ones)\r\n" +
	"#   tags        tags separated by ;\r\n" +
	"name,address,port,os_family,transports,credential,groups,tags\r\n" +
	"#web01,10.0.0.11,,linux,ssh,linux-admin,web;prod,imported\r\n" +
	"#sql01,sql01.corp.example.com,5986,windows,winrm,corp-admin,db,imported;tier1\r\n"

// ParseCSV reads a server list. It returns one candidate per data row;
// rows with problems carry Errors (and show as "invalid" in the preview)
// instead of failing the whole file, so the admin can fix everything in
// one pass. Only problems that make the whole file unreadable (bad
// header, broken quoting, too big) return an error.
//
// Tolerated on purpose, because spreadsheets produce all of these: a
// UTF-8 byte-order mark (Excel "CSV UTF-8"), CRLF line endings, quoted
// fields with embedded commas, header names in any case or order, blank
// lines, # comment lines, and short rows (missing trailing cells).
func ParseCSV(r io.Reader) ([]Candidate, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxCSVBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxCSVBytes {
		return nil, fmt.Errorf("file is larger than %d MiB", MaxCSVBytes>>20)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))

	cr := csv.NewReader(bufio.NewReader(bytes.NewReader(data)))
	cr.Comment = '#'
	cr.FieldsPerRecord = -1 // ragged rows are reported per row, not fatal
	cr.TrimLeadingSpace = true

	header, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return nil, errors.New("file is empty")
	}
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	col := map[string]int{}
	for i, h := range header {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.ReplaceAll(h, " ", "_")
		if h == "" {
			continue
		}
		known := false
		for _, c := range csvColumns {
			if c == h {
				known = true
			}
		}
		if !known {
			return nil, fmt.Errorf("unknown column %q (expected %s)", header[i], strings.Join(csvColumns, ", "))
		}
		if _, dup := col[h]; dup {
			return nil, fmt.Errorf("column %q appears twice", h)
		}
		col[h] = i
	}
	_, hasName := col["name"]
	_, hasAddr := col["address"]
	if !hasName && !hasAddr {
		return nil, errors.New("header needs a name or address column")
	}

	var out []Candidate
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// Broken quoting: encoding/csv cannot resync after it, so
			// this one is fatal. The error already names the line.
			return nil, err
		}
		line, _ := cr.FieldPos(0)
		if len(out) >= MaxCSVRows {
			return nil, fmt.Errorf("more than %d rows; split the file", MaxCSVRows)
		}
		if allBlank(rec) {
			continue
		}
		out = append(out, csvRow(rec, col, len(header), line))
	}
	return out, nil
}

func allBlank(rec []string) bool {
	for _, f := range rec {
		if strings.TrimSpace(f) != "" {
			return false
		}
	}
	return true
}

// csvRow turns one record into a candidate, collecting every problem.
func csvRow(rec []string, col map[string]int, width, line int) Candidate {
	get := func(name string) string {
		i, ok := col[name]
		if !ok || i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}
	c := Candidate{
		Origin:     OriginCSV,
		Row:        line,
		Name:       get("name"),
		Address:    get("address"),
		OSFamily:   strings.ToLower(get("os_family")),
		Credential: get("credential"),
		Transports: lowerAll(splitList(get("transports"))),
		Groups:     splitList(get("groups")),
		Tags:       splitList(get("tags")),
	}
	var errs []string
	if len(rec) > width {
		errs = append(errs, fmt.Sprintf("%d fields but the header has %d (unquoted comma?)", len(rec), width))
	}
	if c.Name == "" && c.Address == "" {
		errs = append(errs, "name or address is required")
	}
	if p := get("port"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			errs = append(errs, fmt.Sprintf("port %q must be a number from 1 to 65535", p))
		} else {
			c.Port = n
		}
	}
	switch c.OSFamily {
	case "", "linux", "windows":
	default:
		errs = append(errs, fmt.Sprintf("os_family %q must be linux or windows", c.OSFamily))
	}
	for _, t := range c.Transports {
		if !validTransports[t] {
			errs = append(errs, fmt.Sprintf("unknown transport %q (use ssh, winrm, rpc or agent)", t))
		}
	}
	if len(c.Transports) == 0 && c.OSFamily != "" {
		c.Transports = DefaultTransports(c.OSFamily)
	}
	// A CSV has no ids of its own, so the server name (or address) is its
	// identity: re-importing an edited file updates the same servers.
	c.SourceID = strings.ToLower(firstNonEmpty(c.Name, c.Address))
	c.Key = c.SourceID
	if c.Key == "" {
		c.Key = fmt.Sprintf("row:%d", line)
	}
	if len(errs) > 0 {
		c.Errors = errs
	}
	return c
}

// splitList splits a ; separated cell, trimming and dropping blanks.
// Commas are accepted too when the cell was quoted ("web, prod").
func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == ',' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func lowerAll(v []string) []string {
	for i := range v {
		v[i] = strings.ToLower(v[i])
	}
	return v
}
