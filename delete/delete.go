package delete

import (
	"errors"

	rootcmd "github.com/NBISweden/sda-cli/cmd"
	"github.com/NBISweden/sda-cli/helpers"
	"github.com/spf13/cobra"
)

var recursiveDelete bool

var deleteCmd = &cobra.Command{
	Use:   "delete [flags] [args]",
	Short: "Delete files from inbox",
	// TODO: add more details in the long description
	Long: `Deletes files in the user's folder in the Sensitive Data Archive (SDA)`,
	// TODO: add the args if necessary
	RunE: func(cmd *cobra.Command, args []string) error {
		configPath := cmd.Root().Flag("config").Value.String()
		err := Delete(args, configPath)
		if err != nil {
			return err
		}

		return nil
	},
}

func init() {
	rootcmd.AddCommand(deleteCmd)
	deleteCmd.Flags().BoolVarP(&recursiveDelete, "recursive", "r", false, "Delete direcotries recursively. Without this flag, paths will be treated as files")
}

func Delete(args []string, configPath string) error {

	// Get the configuration file or the .sda-cli-session
	config, err := helpers.GetAuth(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config file, reason: %v", err)
	}

	err = helpers.CheckTokenExpiration(config.AccessToken)
	if err != nil {
		return err
	}

	// print the host_base for the user
	helpers.PrintHostBase(config.HostBase)

	// Check that input file(s)/folder have been provided
	if len(args) == 0 {
		return errors.New("no files to delete")
	}

	return nil

}
