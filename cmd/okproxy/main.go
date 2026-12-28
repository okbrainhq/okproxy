// Command okproxy is the tunnel server, the client, the desktop app backend
// and the CA tool in one binary.
package main

import (
	"fmt"
	"os"
	"sort"
)

var commands = map[string]func(args []string) error{} // filled by init() in each subcommand file

// version is set by release builds with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	name := os.Args[1]
	if name == "version" {
		fmt.Println("okproxy", version)
		return
	}
	run, ok := commands[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "okproxy: unknown command %q\n", name)
		usage()
		os.Exit(2)
	}
	if err := run(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "okproxy %s: %v\n", name, err)
		os.Exit(exitCode(err))
	}
}

// exitCode looks only at the outermost error on purpose. A wrapped
// *exec.ExitError also has an ExitCode method, and the code of a helper
// program must not become ours.
func exitCode(err error) int {
	if e, ok := err.(interface{ ExitCode() int }); ok {
		return e.ExitCode()
	}
	return 1
}

func usage() {
	names := []string{"version"}
	for name := range commands {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Fprintln(os.Stderr, "usage: okproxy <command> [arguments]\n\ncommands:")
	for _, name := range names {
		fmt.Fprintln(os.Stderr, "  "+name)
	}
}
