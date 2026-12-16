package delete

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	rootcmd "github.com/NBISweden/sda-cli/cmd"
	"github.com/NBISweden/sda-cli/helpers"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
)

var recursiveDelete bool
var dryRun bool
var accessToken string

var deleteCmd = &cobra.Command{
	Use:   "delete [flags] [file(s) | folder(s)]",
	Short: "Delete files from inbox",
	Long: `Delete files or directories from the user's folder in the Sensitive Data Archive (SDA).

Paths are given as they appear in the inbox, as shown by 'sda-cli list'
(e.g. 'data/sample.c4gh').

By default, each argument is treated as a single file. Use '--recursive' (-r)
to delete everything under a directory instead.

Before deleting, the command checks that all given files or directories exist.
If any are missing, nothing is deleted.

Use '--dry-run' to see which files would be deleted without deleting them.`,
	Args: cobra.MinimumNArgs(1),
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
	deleteCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Show which files would be deleted without deleting them")
	deleteCmd.Flags().StringVar(&accessToken, "access-token", "", "Access token for the SDA inbox service. This is optional if already set in the config file or as 'ACCESSTOKEN' environment variable")
}

func Delete(args []string, configPath string) error {
	// Get the configuration file
	config, err := helpers.GetAuth(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config file, reason: %v", err)
	}

	if accessToken == "" && os.Getenv("ACCESSTOKEN") == "" && config.AccessToken == "" {
		return errors.New("no access token supplied")
	}

	if accessToken != "" {
		config.AccessToken = accessToken
	} else if envToken := os.Getenv("ACCESSTOKEN"); envToken != "" {
		config.AccessToken = envToken
	}

	err = helpers.CheckTokenExpiration(config.AccessToken)
	if err != nil {
		return err
	}

	helpers.PrintHostBase(config.HostBase)

	s3Client, err := helpers.CreateS3Client(*config, "us-east-1")
	if err != nil {
		return err
	}

	if recursiveDelete {
		return deleteDirectories(s3Client, *config, args)
	}

	return deleteFiles(s3Client, config.AccessKey, args)
}

// deleteDirectories removes all files under the given directories in the user's folder
func deleteDirectories(s3Client *s3.Client, config helpers.Config, dirs []string) error {
	var filesList []string
	var missingDirs []string
	for _, dir := range dirs {
		// Add a trailing slash so that e.g. "dir" does not also match "dir2"
		prefix := strings.TrimSuffix(dir, "/") + "/"

		objects, err := helpers.ListFiles(config, prefix)
		if err != nil {
			return fmt.Errorf("failed to list files in %s, reason: %v", dir, err)
		}

		// A directory with no files under it does not exist in S3
		if len(objects) == 0 {
			missingDirs = append(missingDirs, dir)

			continue
		}

		for _, object := range objects {
			filesList = append(filesList, strings.TrimPrefix(aws.ToString(object.Key), config.AccessKey+"/"))
		}
	}
	if len(missingDirs) > 0 {
		return fmt.Errorf("directories not found: %s", strings.Join(missingDirs, ", "))
	}

	return deleteFiles(s3Client, config.AccessKey, filesList)
}

// deleteFiles removes the given files from the user's bucket
func deleteFiles(s3Client *s3.Client, bucket string, filesList []string) error {
	// Check that all files exist in bucket before start deleting
	var missingFiles []string
	for _, file := range filesList {
		_, err := s3Client.HeadObject(context.Background(), &s3.HeadObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(file),
		})
		if err != nil {
			var notFound *types.NotFound
			if errors.As(err, &notFound) {
				missingFiles = append(missingFiles, file)

				continue
			}

			return fmt.Errorf("failed to check file %s, reason: %v", file, err)
		}
	}
	if len(missingFiles) > 0 {
		return fmt.Errorf("files not found: %s", strings.Join(missingFiles, ", "))
	}

	if dryRun {
		for _, file := range filesList {
			_, _ = fmt.Printf("Would delete file: %s\n", file)
		}

		return nil
	}

	for _, file := range filesList {
		_, err := s3Client.DeleteObject(context.Background(), &s3.DeleteObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(file),
		})
		if err != nil {
			return fmt.Errorf("failed to delete file %s, reason: %v", file, err)
		}
		_, _ = fmt.Printf("Deleted file: %s\n", file)
	}

	return nil
}
