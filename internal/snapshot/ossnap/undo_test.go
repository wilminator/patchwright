package ossnap

import (
	"context"
	"reflect"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func TestMissingVersions(t *testing.T) {
	up := func(name, cur string) model.Update { return model.Update{Name: name, CurrentVersion: cur} }
	for _, c := range []struct {
		driver, match, out string
		ups                []model.Update
		want               []string
	}{
		{"apt", "apt-cache madison 'patch' 'curl'",
			" patch | 2.7.6-7build3 | http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n" +
				"  curl | 8.5.0-2ubuntu10.6 | http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n" +
				"  curl | 8.5.0-2ubuntu10 | http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n",
			[]model.Update{up("patch", "2.7.6-7build3"), up("curl", "8.5.0-2ubuntu10.4"), up("linux-image-6.8.0-60-generic", "")}, []string{"curl"}},
		{"dnf", "dnf -q repoquery", "vim-minimal|2:8.2.2637-43.el9\n\nvim-minimal|2:8.2.2637-44.el9\nopenssl|1:3.5.1-1.el9\nrsync|3.2.5-3.el9\n",
			[]model.Update{up("vim-minimal", "2:8.2.2637-43.el9"), up("rsync", "0:3.2.5-3.el9"), up("openssl", "1:3.2.2-6.el9"), up("kernel-core", "5.14.0-1")}, []string{"openssl"}},
		{"yum", "yum -q --showduplicates", "Available Packages\nbash.x86_64     4.2.46-34.el7    base\na-very-long-package-name.x86_64\n                1:1.0-1.el7      updates\n",
			[]model.Update{up("bash", "4.2.46-34.el7"), up("a-very-long-package-name", "1:1.0-1.el7"), up("zlib", "1.2.7-18.el7")}, []string{"zlib"}},
		{"zypper", "zypper --non-interactive", "S | Name | Type | Version | Arch | Repository\n--+---+---+---+---+---\ni | curl | package | 8.0.1-1 | x86_64 | (System Packages)\nv | curl | package | 8.0.1-2 | x86_64 | Updates\ni | zlib | package | 1.2.13-1 | x86_64 | Main\n",
			[]model.Update{up("curl", "8.0.1-1"), up("zlib", "1.2.13-1")}, []string{"curl"}},
	} {
		got, err := MissingVersions(context.Background(), fake.New(transport.SSH).On(c.match, fake.Response{Stdout: c.out}), c.driver, c.ups)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, %v; want %v", c.driver, got, err, c.want)
		}
	}
}
