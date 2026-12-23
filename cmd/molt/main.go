// Command molt rotates static credentials next to a secret store.
package main

import (
	"os"

	"github.com/jfryman/molt/internal/cli"
)

func main() { os.Exit(cli.Main()) }
