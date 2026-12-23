package repoindex

import _ "embed"

//go:embed keyrings/ubuntu-archive-keyring.gpg
var ubuntuKeyring []byte

// Keyring returns a built-in vendor signing keyring by name. A source only
// trusts the keyring it names, never the host's own.
func Keyring(name string) ([]byte, bool) {
	switch name {
	case "ubuntu":
		return ubuntuKeyring, true
	}
	return nil, false
}
