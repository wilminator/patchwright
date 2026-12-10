package importer

import (
	"strings"
	"testing"
)

func TestParseCSVTolerance(t *testing.T) {
	// BOM, CRLF, header in odd case/order with a space, quoted field with
	// a comma, blank line, comment line, short row.
	in := "\xef\xbb\xbfAddress,Name,OS Family,Tags,transports,groups\r\n" +
		"10.0.0.1,web01,linux,\"a;b\",ssh,web\r\n" +
		"\r\n" +
		"# a comment\r\n" +
		"sql01.corp.local,SQL01,windows,\"tier1, db\",,\r\n" +
		"10.0.0.3,short\r\n"
	cs, err := ParseCSV(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 3 {
		t.Fatalf("got %d rows: %+v", len(cs), cs)
	}
	if c := cs[0]; c.Name != "web01" || c.Address != "10.0.0.1" || c.OSFamily != "linux" ||
		strings.Join(c.Tags, "|") != "a|b" || strings.Join(c.Groups, "|") != "web" || c.Key != "web01" || c.Row != 2 {
		t.Errorf("row 1: %+v", c)
	}
	// Quoted comma split as a list; windows default transport; key lower-cased.
	if c := cs[1]; strings.Join(c.Tags, "|") != "tier1|db" || strings.Join(c.Transports, ",") != "winrm" || c.SourceID != "sql01" {
		t.Errorf("row 2: %+v", c)
	}
	if c := cs[2]; c.Name != "short" || len(c.Errors) != 0 || c.Row != 6 {
		t.Errorf("short row: %+v", c)
	}
}

func TestParseCSVRowErrors(t *testing.T) {
	in := "name,address,port,os_family,transports\n" +
		",,,,\n" + // blank row: skipped entirely
		"a,,99999,,\n" +
		"b,,22,beos,telnet\n" +
		",,,linux,\n" +
		"c,1.2.3.4,22,linux,ssh,extra\n"
	cs, err := ParseCSV(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 4 {
		t.Fatalf("got %d: %+v", len(cs), cs)
	}
	want := []string{"port", "os_family", "name or address", "fields"}
	for i, w := range want {
		if !strings.Contains(strings.Join(cs[i].Errors, ";"), w) {
			t.Errorf("row %d errors %v, want mention of %q", i, cs[i].Errors, w)
		}
	}
	if len(cs[1].Errors) != 2 { // bad os_family + bad transport
		t.Errorf("row b errors: %v", cs[1].Errors)
	}
	if cs[2].Key != "row:5" {
		t.Errorf("key for nameless row = %q", cs[2].Key)
	}
}

func TestParseCSVFileErrors(t *testing.T) {
	for name, in := range map[string]string{
		"empty":     "",
		"unknown":   "name,adress\nx,y\n",
		"duplicate": "name,name\n",
		"no key":    "port,tags\n22,x\n",
		"bad quote": "name\n\"unterminated\n",
	} {
		if _, err := ParseCSV(strings.NewReader(in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestCSVTemplateParses(t *testing.T) {
	cs, err := ParseCSV(strings.NewReader(CSVTemplate))
	if err != nil || len(cs) != 0 {
		t.Fatalf("template: %v %+v", err, cs)
	}
	// Uncommenting the examples gives valid rows.
	cs, err = ParseCSV(strings.NewReader(strings.ReplaceAll(CSVTemplate, "#web01", "web01")))
	if err != nil || len(cs) != 1 || len(cs[0].Errors) != 0 || cs[0].Port != 0 {
		t.Fatalf("example: %v %+v", err, cs)
	}
}
