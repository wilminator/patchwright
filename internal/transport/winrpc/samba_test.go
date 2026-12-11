package winrpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

// TestAgainstSamba is an integration test: test/smb/run.sh starts two
// real Samba servers and sets the environment. Without it the test skips.
// See that script for what Samba can and cannot stand in for.
func TestAgainstSamba(t *testing.T) {
	addr := os.Getenv("PATCHWRIGHT_TEST_SMB_ADDR")
	if addr == "" {
		t.Skip("no test SMB server; run sudo test/smb/run.sh")
	}
	port, _ := strconv.Atoi(os.Getenv("PATCHWRIGHT_TEST_SMB_PORT"))
	port2, _ := strconv.Atoi(os.Getenv("PATCHWRIGHT_TEST_SMB2_PORT"))
	adminDir := os.Getenv("PATCHWRIGHT_TEST_SMB_ADMIN_DIR")
	cDir := os.Getenv("PATCHWRIGHT_TEST_SMB_C_DIR")
	admin := Config{Address: addr, Port: port, Username: `PWTEST\root`, Password: "Adm1n!pw", DialTimeout: 10 * time.Second}
	ctx := context.Background()

	t.Run("dial and copy files", func(t *testing.T) {
		c, err := Dial(ctx, admin)
		if err != nil {
			t.Fatal(err)
		}
		// 3 MB crosses many SMB write requests.
		data := make([]byte, 3<<20+17)
		_, _ = rand.Read(data)
		if err := os.MkdirAll(filepath.Join(cDir, "ProgramData", "Patchwright"), 0o777); err != nil {
			t.Fatal(err)
		}
		if err := c.Put(ctx, `C:\ProgramData\Patchwright\blob.bin`, bytes.NewReader(data), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(cDir, "ProgramData", "Patchwright", "blob.bin"))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("copied file differs (len %d, err %v)", len(got), err)
		}
		// Overwrite with something shorter: the file must be truncated.
		if err := c.Put(ctx, `C:\ProgramData\Patchwright\blob.bin`, strings.NewReader("short"), 0); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(filepath.Join(cDir, "ProgramData", "Patchwright", "blob.bin")); string(got) != "short" {
			t.Errorf("not truncated: %q", got)
		}
		// Tail reads, as Run uses them.
		p := winPath{"ADMIN$", `Temp\tail.txt`}
		if err := c.r.writeFile(ctx, p, strings.NewReader("hello world")); err != nil {
			t.Fatal(err)
		}
		if b, err := c.r.readFrom(ctx, p, 6); err != nil || string(b) != "world" {
			t.Errorf("readFrom = %q %v", b, err)
		}
		if err := c.r.remove(ctx, p); err != nil {
			t.Fatal(err)
		}
		if _, err := c.r.readFrom(ctx, p, 0); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("removed file: %v", err)
		}
		if err := c.r.remove(ctx, p); err != nil {
			t.Errorf("removing a missing file: %v", err)
		}

		// Samba has no CreateService: Run must fail at that step and
		// remove the script it uploaded.
		_, err = c.Run(ctx, transport.Command{Shell: transport.PowerShell, Script: "Write-Output hi"})
		if err == nil || !strings.Contains(err.Error(), "create service") {
			t.Errorf("Run against Samba: %v", err)
		}
		if left, _ := os.ReadDir(filepath.Join(adminDir, "Temp")); len(left) != 0 {
			t.Errorf("files left in ADMIN$\\Temp: %v", left)
		}
		start := time.Now()
		if err := c.Close(); err != nil {
			t.Error(err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("Close took %s", d)
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		cfg := admin
		cfg.Password = "nope"
		_, err := Dial(ctx, cfg)
		if err == nil || !strings.Contains(err.Error(), "wrong user name or password") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("not an administrator", func(t *testing.T) {
		cfg := admin
		cfg.Username, cfg.Password = `PWTEST\pwsmbuser`, "Us3r!pw"
		_, err := Dial(ctx, cfg)
		if err == nil || !strings.Contains(err.Error(), "local administrator") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("refuses SMB 2 without encryption", func(t *testing.T) {
		cfg := admin
		cfg.Port = port2
		_, err := Dial(ctx, cfg)
		if !errors.Is(err, errNoSMB3) {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("nothing listening", func(t *testing.T) {
		cfg := admin
		cfg.Port = 1
		_, err := Dial(ctx, cfg)
		if err == nil || !strings.Contains(err.Error(), "TCP 445") {
			t.Errorf("err = %v", err)
		}
	})
}
