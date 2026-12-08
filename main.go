package main

import (
	"os"

	"github.com/NBISweden/sda-cli/cmd"
	_ "github.com/NBISweden/sda-cli/create_key"
	_ "github.com/NBISweden/sda-cli/decrypt"
	_ "github.com/NBISweden/sda-cli/download"
	_ "github.com/NBISweden/sda-cli/encrypt"
	_ "github.com/NBISweden/sda-cli/htsget"
	_ "github.com/NBISweden/sda-cli/list"
	_ "github.com/NBISweden/sda-cli/login"
	_ "github.com/NBISweden/sda-cli/upload"
	_ "github.com/NBISweden/sda-cli/version"
	_ "github.com/NBISweden/sda-cli/delete"
)

func main() {
	err := cmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}
