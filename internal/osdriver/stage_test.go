package osdriver

import (
	"context"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseStageList(t *testing.T) {
	fs := ParseStageList(sha + " 1234 curl_8.6.0-1_amd64.deb curl 8.6.0-1 amd64\nnoise\nshort 1 x.deb\n" + sha + " 9 ../evil.deb\n" +
		sha + " 5 a-1.x86_64.rpm a 0:1-1 x86_64\n")
	if len(fs) != 2 || fs[1].Version != "1-1" || fs[1].Package != "a" {
		t.Fatalf("%+v", fs)
	}
	if fs[0].Name != "curl_8.6.0-1_amd64.deb" || fs[0].Size != 1234 || fs[0].SHA256 != sha || fs[0].Package != "curl" {
		t.Fatalf("%+v", fs)
	}
}

// apt keeps the epoch of a version in the file name as %3a; such a file must still be listed and cached.
func TestParseStageListEpochFileName(t *testing.T) {
	fs := ParseStageList(sha + " 208134 cryptsetup_2%3a2.7.0-1ubuntu4.4_amd64.deb cryptsetup 2:2.7.0-1ubuntu4.4 amd64\n")
	if len(fs) != 1 || fs[0].Name != "cryptsetup_2%3a2.7.0-1ubuntu4.4_amd64.deb" || fs[0].Version != "2:2.7.0-1ubuntu4.4" {
		t.Fatalf("%+v", fs)
	}
	if !ValidStageFile("cryptsetup_2%3a2.7.0-1ubuntu4.4_amd64.deb") || ValidStageFile("a%2fb/../x.deb") {
		t.Fatal("epoch names must be valid and path separators must not be")
	}
}

func TestAptStage(t *testing.T) {
	ft := fake.New(transport.SSH).
		On("mkdir -p", fake.Response{}).
		On("'bad=1'", fake.Response{ExitCode: 100, Stderr: "E: Version '1' for 'bad' was not found"}).
		On("--download-only install", fake.Response{}).
		On("sha256sum", fake.Response{Stdout: sha + " 77 curl_8.6.0-1_amd64.deb\n"})
	d, _ := Get("apt")
	res, err := d.(Stager).Stage(context.Background(), ft, []StageItem{{Name: "curl", Version: "8.6.0-1", Arch: "amd64"}, {Name: "bad", Version: "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || len(res.Failed) != 1 || res.Failed[0].Item.Name != "bad" {
		t.Fatalf("%+v", res)
	}
	var sawDownload bool
	for _, c := range ft.Commands {
		if strings.Contains(c.Script, "--download-only install 'curl:amd64=8.6.0-1'") && strings.Contains(c.Script, "Dir::Cache::archives="+StageDir) && c.Sudo {
			sawDownload = true
		}
	}
	if !sawDownload {
		t.Errorf("download command not issued as root with the stage dir: %+v", ft.Commands)
	}
}

func TestStageRejectsBadInput(t *testing.T) {
	d, _ := Get("dnf")
	ft := fake.New(transport.SSH)
	if _, err := d.(Stager).Stage(context.Background(), ft, []StageItem{{Name: "x", Version: "1; rm -rf /"}}); err == nil {
		t.Error("shell metacharacters in a version were accepted")
	}
	if err := d.(FileInstaller).InstallFiles(context.Background(), ft, []string{"../x.rpm"}); err == nil {
		t.Error("path traversal accepted")
	}
}

func TestRpmStageAndInstallFiles(t *testing.T) {
	ft := fake.New(transport.SSH).
		On("--downloadonly", fake.Response{}).
		On("mkdir -p", fake.Response{}).
		On("sha256sum", fake.Response{Stdout: sha + " 5 curl-8.6-1.x86_64.rpm\n"}).
		On("-y install '"+StageDir+"/curl-8.6-1.x86_64.rpm'", fake.Response{})
	d, _ := Get("dnf")
	res, err := d.(Stager).Stage(context.Background(), ft, []StageItem{{Name: "curl", Version: "8.6-1", Arch: "x86_64"}})
	if err != nil || len(res.Files) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if err := d.(FileInstaller).InstallFiles(context.Background(), ft, []string{"curl-8.6-1.x86_64.rpm"}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range ft.Commands {
		if strings.Contains(c.Script, "dnf -y install --downloadonly --downloaddir="+StageDir+" 'curl-8.6-1.x86_64'") {
			found = true
		}
	}
	if !found {
		t.Errorf("%+v", ft.Commands)
	}
}
