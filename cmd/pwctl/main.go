// pwctl signs a person in to Patchwright from the command line and hands the
// access token to a script, so the script can call the REST API as that
// person. The token is never printed unless you ask for it.
//
//	pwctl login --fd N | --file PATH     sign in (approve the code in a browser)
//	pwctl token --fd N | --file PATH     a fresh access token from the saved login
//	pwctl exec -- COMMAND [ARGS...]      run a command with PATCHWRIGHT_URL and PATCHWRIGHT_TOKEN set
//	pwctl logout                         end the saved login
//
// Connection: --url / PATCHWRIGHT_URL, --ca-file / PATCHWRIGHT_CA_FILE,
// --insecure / PATCHWRIGHT_INSECURE=1 (lab with a self-signed certificate).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"github.com/wilminator/patchwright/internal/pwctl"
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
	code, err := run(cmd, args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pwctl:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: pwctl <login|token|exec|logout|version> [flags]
  pwctl login --fd N | --file PATH
  pwctl token --fd N | --file PATH
  pwctl exec [flags] -- COMMAND [ARGS...]
  pwctl logout
Set PATCHWRIGHT_URL (or use --url).`)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func run(cmd string, args []string) (int, error) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	urlF := fs.String("url", env("PATCHWRIGHT_URL", ""), "Patchwright base URL, e.g. https://patchwright.example:8444")
	caF := fs.String("ca-file", env("PATCHWRIGHT_CA_FILE", ""), "PEM file with the CA that signed the server certificate")
	insecure := fs.Bool("insecure", os.Getenv("PATCHWRIGHT_INSECURE") == "1", "skip certificate verification (lab only)")
	fd := fs.Int("fd", -1, "write the access token to this open file descriptor (Linux, macOS)")
	file := fs.String("file", "", "write the access token to this file, created private (works on Windows)")
	noStore := fs.Bool("no-store", false, "login: do not save the renewable login in the user config directory")
	name := fs.String("client-name", defaultClientName(), "name shown when you approve the login")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if *urlF == "" {
		return 2, errors.New("set --url or PATCHWRIGHT_URL")
	}
	c, err := pwctl.NewClient(*urlF, *caF, *insecure)
	if err != nil {
		return 1, err
	}
	store, err := pwctl.DefaultStore()
	if err != nil {
		return 1, err
	}
	ctx := context.Background()
	out := func() (func(string) error, error) { return openOutput(*fd, *file) }

	switch cmd {
	case "login":
		write, err := out()
		if err != nil {
			return 2, err
		}
		t, err := c.Login(ctx, *name, os.Stderr)
		if err != nil {
			return 1, err
		}
		if !*noStore {
			if err := store.Put(c.BaseURL, t.RefreshToken, t.RefreshExpiresAt); err != nil {
				return 1, fmt.Errorf("save login: %w", err)
			}
		}
		return 0, write(t.AccessToken)
	case "token":
		write, err := out()
		if err != nil {
			return 2, err
		}
		t, err := pwctl.Renew(ctx, c, store)
		if err != nil {
			return 1, err
		}
		return 0, write(t.AccessToken)
	case "exec":
		rest := fs.Args()
		if len(rest) == 0 {
			return 2, errors.New("exec needs a command after --")
		}
		t, err := pwctl.Renew(ctx, c, store)
		if err != nil { // not signed in yet: sign in now
			if t, err = c.Login(ctx, *name, os.Stderr); err != nil {
				return 1, err
			}
			if !*noStore {
				_ = store.Put(c.BaseURL, t.RefreshToken, t.RefreshExpiresAt)
			}
		}
		child := exec.Command(rest[0], rest[1:]...)
		child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
		child.Env = append(os.Environ(), "PATCHWRIGHT_URL="+c.BaseURL, "PATCHWRIGHT_TOKEN="+t.AccessToken)
		if err := child.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return ee.ExitCode(), nil
			}
			return 127, err
		}
		return 0, nil
	case "logout":
		if rt, ok := store.Get(c.BaseURL); ok {
			if err := c.Revoke(ctx, rt); err != nil {
				fmt.Fprintln(os.Stderr, "pwctl: the server could not be told:", err)
			}
		}
		return 0, store.Delete(c.BaseURL)
	}
	usage()
	return 2, fmt.Errorf("unknown command %q", cmd)
}

func defaultClientName() string {
	h, _ := os.Hostname()
	if h == "" {
		h = "unknown host"
	}
	return fmt.Sprintf("pwctl on %s (%s)", h, runtime.GOOS)
}

// openOutput returns a function that writes the token to the descriptor or
// file the caller chose. There is no default: a token must never land on
// stdout or stderr by accident.
func openOutput(fd int, path string) (func(string) error, error) {
	switch {
	case fd >= 0 && path != "":
		return nil, errors.New("use --fd or --file, not both")
	case path != "":
		return func(tok string) error {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = fmt.Fprintln(f, tok)
			return err
		}, nil
	case fd >= 0:
		if runtime.GOOS == "windows" {
			return nil, errors.New("--fd is not available on Windows: use --file")
		}
		f := os.NewFile(uintptr(fd), "token-fd")
		if f == nil {
			return nil, fmt.Errorf("file descriptor %d is not usable", fd)
		}
		if _, err := f.Stat(); err != nil {
			return nil, fmt.Errorf("file descriptor %d is not open: open it in the calling shell, e.g. 3>&1", fd)
		}
		return func(tok string) error { _, err := fmt.Fprintln(f, tok); return err }, nil
	}
	return nil, errors.New("say where the token goes: --fd N (an open descriptor, e.g. 3) or --file PATH; it is never printed by default")
}
