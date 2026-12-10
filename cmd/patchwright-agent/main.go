// Command patchwright-agent is the optional agent: a single static binary
// that dials out to the Patchwright gateway and acts as a remote transport.
// It carries no patching logic (docs/architecture.md §6). Placeholder until
// the agent phase.
package main

import (
	"flag"
	"fmt"

	"github.com/wilminator/patchwright/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	fmt.Println("patchwright-agent: not implemented yet (see docs/architecture.md §6)")
}
