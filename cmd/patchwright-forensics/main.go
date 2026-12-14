// patchwright-forensics lists and downloads error bundles of failed
// Patchwright jobs and summarises them offline.
//
//	patchwright-forensics list    [--since T] [--server ID]
//	patchwright-forensics fetch   [-o DIR] [--refresh] JOB_ID...
//	patchwright-forensics fetch-new -o DIR [--since T]   (skips bundles already in DIR)
//	patchwright-forensics analyze BUNDLE.zip...
//
// Connection: --url / PATCHWRIGHT_URL, --token / PATCHWRIGHT_TOKEN (an API
// token with scope bundles:read), --ca-file / PATCHWRIGHT_CA_FILE, and
// --insecure / PATCHWRIGHT_INSECURE=1 for a lab with a self-signed certificate.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/wilminator/patchwright/internal/forensics"
	"github.com/wilminator/patchwright/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "version" {
		fmt.Println(version.Version)
		return
	}
	if err := run(cmd, args); err != nil {
		fmt.Fprintln(os.Stderr, "patchwright-forensics:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: patchwright-forensics <list|fetch|fetch-new|analyze|version> [flags] [args]
Set PATCHWRIGHT_URL and PATCHWRIGHT_TOKEN (or use --url and --token).`)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func run(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	urlF := fs.String("url", env("PATCHWRIGHT_URL", ""), "Patchwright base URL, e.g. https://patchwright.example:8444")
	tokenF := fs.String("token", env("PATCHWRIGHT_TOKEN", ""), "API key (scope error-bundles:read)")
	caF := fs.String("ca-file", env("PATCHWRIGHT_CA_FILE", ""), "PEM file with the CA that signed the server certificate")
	insecure := fs.Bool("insecure", os.Getenv("PATCHWRIGHT_INSECURE") == "1", "skip certificate verification (lab only)")
	sinceF := fs.String("since", "", "only jobs finished after this RFC 3339 time")
	serverF := fs.Int64("server", 0, "only this server id")
	outF := fs.String("o", ".", "directory to write bundles to")
	refresh := fs.Bool("refresh", false, "ask the server to read the target's logs again first")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var since time.Time
	if *sinceF != "" {
		t, err := time.Parse(time.RFC3339, *sinceF)
		if err != nil {
			return fmt.Errorf("--since: %w", err)
		}
		since = t
	}
	ctx := context.Background()

	if cmd == "analyze" {
		if fs.NArg() == 0 {
			return fmt.Errorf("analyze needs one or more bundle files")
		}
		for _, f := range fs.Args() {
			data, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			b, err := forensics.Open(data)
			if err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			fmt.Printf("=== %s ===\n%s\n", f, b.Report())
		}
		return nil
	}

	if *urlF == "" || *tokenF == "" {
		return fmt.Errorf("set --url and --token (or PATCHWRIGHT_URL and PATCHWRIGHT_TOKEN)")
	}
	c, err := forensics.NewClient(*urlF, *tokenF, *caF, *insecure)
	if err != nil {
		return err
	}
	switch cmd {
	case "list":
		items, err := c.List(ctx, since, *serverF)
		if err != nil {
			return err
		}
		for _, it := range items {
			fin := "-"
			if it.FinishedAt != nil {
				fin = it.FinishedAt.Local().Format("2006-01-02 15:04")
			}
			fmt.Printf("%d\t%s\t%s\t%s\t%s\t%s\n", it.JobID, fin, it.Status, it.Kind, it.ServerName, it.Error)
		}
	case "fetch":
		if fs.NArg() == 0 {
			return fmt.Errorf("fetch needs one or more job ids")
		}
		for _, a := range fs.Args() {
			id, err := strconv.ParseInt(a, 10, 64)
			if err != nil {
				return fmt.Errorf("job id %q", a)
			}
			p, err := save(ctx, c, id, *refresh, *outF)
			if err != nil {
				return err
			}
			fmt.Println(p)
		}
	case "fetch-new":
		items, err := c.List(ctx, since, *serverF)
		if err != nil {
			return err
		}
		for _, it := range items {
			dst := filepath.Join(*outF, bundleName(it.JobID))
			if _, err := os.Stat(dst); err == nil {
				continue
			}
			p, err := save(ctx, c, it.JobID, *refresh, *outF)
			if err != nil {
				return err
			}
			fmt.Println(p)
		}
	default:
		usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
	return nil
}

func bundleName(id int64) string { return fmt.Sprintf("patchwright-job-%d.zip", id) }

func save(ctx context.Context, c *forensics.Client, id int64, refresh bool, dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := c.Download(ctx, id, refresh, &buf); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, bundleName(id))
	return dst, os.WriteFile(dst, buf.Bytes(), 0o600)
}
