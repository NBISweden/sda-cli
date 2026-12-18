package delete

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/golang-jwt/jwt"
	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3mem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
)

type DeleteTestSuite struct {
	suite.Suite
	configPath        string
	configPathNoToken string
	accessToken       string
	testFiles         []string
	s3HTTPServer      *httptest.Server
	s3Client          *s3.Client
}

var configFormat = `
access_token = %[1]s
host_base = %[2]s
encoding = UTF-8
host_bucket = %[2]s
multipart_chunk_size_mb = 50
secret_key = dummy
access_key = dummy
use_https = False
check_ssl_certificate = False
check_ssl_hostname = False
socket_timeout = 30
human_readable_sizes = True
guess_mime_type = True
encrypt = False
`

func TestDeleteTestSuite(t *testing.T) {
	suite.Run(t, new(DeleteTestSuite))
}

func (s *DeleteTestSuite) generateDummyToken() string {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		s.FailNow("failed to generate key", err)
	}

	claims := &jwt.StandardClaims{
		Issuer:    "test",
		ExpiresAt: time.Now().Add(time.Minute * 2).Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	ss, err := token.SignedString(privateKey)
	if err != nil {
		s.FailNow("failed to sign token", err)
	}

	return ss
}

// inboxProxy mimics the SDA inbox proxy in front of gofakes3. Requests for a
// single file in the user's bucket ("/<user>/<path>") are stored under
// "<user>/<path>", the way the inbox stores them, so that they match the keys
// returned by helpers.ListFiles. All other requests (create bucket, list) are
// passed through unchanged. Without this the recursive delete cannot be tested.
// Like the inbox proxy, deleting a file that does not exist returns 404
// (gofakes3 itself returns success, as S3 does).
func inboxProxy(next http.Handler, user string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if key, ok := strings.CutPrefix(r.URL.Path, "/"+user+"/"); ok && key != "" {
			r.URL.Path = "/" + user + "/" + user + "/" + key
			r.URL.RawPath = ""

			if r.Method == http.MethodDelete {
				head := httptest.NewRecorder()
				next.ServeHTTP(head, httptest.NewRequest(http.MethodHead, r.URL.String(), nil))
				if head.Code == http.StatusNotFound {
					http.Error(w, "Not Found", http.StatusNotFound)

					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *DeleteTestSuite) SetupSuite() {
	accessToken := s.generateDummyToken()
	s.accessToken = accessToken

	backend := s3mem.New()
	faker := gofakes3.New(backend)
	s.s3HTTPServer = httptest.NewServer(inboxProxy(faker.Server(), "dummy"))

	awsConfig, err := config.LoadDefaultConfig(context.Background(),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("dummy", "dummy", accessToken)),
		config.WithRegion("eu-central-1"),
		config.WithBaseEndpoint(s.s3HTTPServer.URL),
	)
	if err != nil {
		s.FailNow("failed to create aws config", err)
	}

	s.s3Client = s3.NewFromConfig(awsConfig, func(o *s3.Options) {
		o.UsePathStyle = true
		o.EndpointOptions.DisableHTTPS = true
	})

	cparams := &s3.CreateBucketInput{
		Bucket: aws.String("dummy"),
	}
	_, err = s.s3Client.CreateBucket(context.Background(), cparams)
	if err != nil {
		s.FailNow("failed to create s3 bucket", err)
	}

	s.configPath = filepath.Join(s.T().TempDir(), "s3cmd.conf")
	if err = os.WriteFile(s.configPath, fmt.Appendf([]byte{}, configFormat, accessToken, s.s3HTTPServer.URL), 0600); err != nil {
		s.FailNow("failed to write to s3cmd.conf test file", err)
	}

	s.configPathNoToken = filepath.Join(s.T().TempDir(), "s3cmd-no-token.conf")
	if err = os.WriteFile(s.configPathNoToken, fmt.Appendf([]byte{}, configFormat, "", s.s3HTTPServer.URL), 0600); err != nil {
		s.FailNow("failed to write to s3cmd-no-token.conf test file", err)
	}
}

func (s *DeleteTestSuite) TearDownSuite() {
	s.s3HTTPServer.Close()
}

func (s *DeleteTestSuite) SetupTest() {
	deleteCmd.Root().Flag("config").Value.Set(s.configPath)
	deleteCmd.Flag("recursive").Value.Set("false")
	deleteCmd.Flag("dry-run").Value.Set("false")
	deleteCmd.Flag("yes").Value.Set("false")
	deleteCmd.Flag("access-token").Value.Set("")
	_ = os.Unsetenv("ACCESSTOKEN")
	os.Args = []string{"", "delete"}

	s.testFiles = []string{
		"dummyFolder1/testfile1",
		"dummyFolder1/testfile2",
		"dummyFolder2/testfile1",
		"dummyFolder2/testfile2",
	}
	uploader := transfermanager.New(s.s3Client)
	for _, file := range s.testFiles {
		_, err := uploader.UploadObject(context.Background(), &transfermanager.UploadObjectInput{
			Body:            strings.NewReader("test content"),
			Bucket:          aws.String("dummy"),
			Key:             aws.String(file),
			ContentEncoding: aws.String("UTF-8"),
		})
		if err != nil {
			s.FailNow("failed to upload test file", err)
		}
	}
}

func (s *DeleteTestSuite) fileExists(file string) bool {
	_, err := s.s3Client.HeadObject(context.Background(), &s3.HeadObjectInput{
		Bucket: aws.String("dummy"),
		Key:    aws.String(file),
	})

	return err == nil
}

func (s *DeleteTestSuite) captureStdout() (string, error) {
	rescueStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := deleteCmd.Execute()

	_ = w.Close()
	os.Stdout = rescueStdout
	output, _ := io.ReadAll(r)
	_ = r.Close()

	return string(output), err
}

func (s *DeleteTestSuite) captureStderr() (string, error) {
	rescueStderr := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w

	err := deleteCmd.Execute()

	_ = w.Close()
	os.Stderr = rescueStderr
	output, _ := io.ReadAll(r)
	_ = r.Close()

	return string(output), err
}

// setStdin makes the given input available on stdin and returns a function that restores stdin
func (s *DeleteTestSuite) setStdin(input string) func() {
	rescueStdin := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		s.FailNow("failed to create pipe for stdin", err)
	}
	_, _ = w.WriteString(input)
	_ = w.Close()
	os.Stdin = r

	return func() {
		os.Stdin = rescueStdin
		_ = r.Close()
	}
}

func (s *DeleteTestSuite) TestDeleteNoConfig() {
	os.Args = []string{"", "delete", "dummyFolder1/testfile1"}
	deleteCmd.Root().Flag("config").Value.Set("")

	err := deleteCmd.Execute()
	assert.EqualError(s.T(), err, "failed to load config file, reason: failed to read the configuration file")
}

func (s *DeleteTestSuite) TestDeleteNoArgs() {
	os.Args = []string{"", "delete"}

	err := deleteCmd.Execute()
	assert.EqualError(s.T(), err, "requires at least 1 arg(s), only received 0")
}

func (s *DeleteTestSuite) TestDeleteOneFile() {
	os.Args = []string{"", "delete", "--yes", "dummyFolder1/testfile1"}

	err := deleteCmd.Execute()
	assert.NoError(s.T(), err)

	assert.False(s.T(), s.fileExists("dummyFolder1/testfile1"))
	assert.True(s.T(), s.fileExists("dummyFolder1/testfile2"))
	assert.True(s.T(), s.fileExists("dummyFolder2/testfile1"))
	assert.True(s.T(), s.fileExists("dummyFolder2/testfile2"))
}

func (s *DeleteTestSuite) TestDeleteTwoFiles() {
	os.Args = []string{"", "delete", "--yes", "dummyFolder1/testfile1", "dummyFolder2/testfile2"}

	err := deleteCmd.Execute()
	assert.NoError(s.T(), err)

	assert.False(s.T(), s.fileExists("dummyFolder1/testfile1"))
	assert.False(s.T(), s.fileExists("dummyFolder2/testfile2"))
	assert.True(s.T(), s.fileExists("dummyFolder1/testfile2"))
	assert.True(s.T(), s.fileExists("dummyFolder2/testfile1"))
}

func (s *DeleteTestSuite) TestDeleteFileNotFound() {
	os.Args = []string{"", "delete", "--yes", "dummyFolder1/wrongfile"}

	output, err := s.captureStderr()
	assert.NoError(s.T(), err)
	assert.Contains(s.T(), output, "Warning: file dummyFolder1/wrongfile does not exist, skipping")

	for _, file := range s.testFiles {
		assert.True(s.T(), s.fileExists(file))
	}
}

func (s *DeleteTestSuite) TestDeleteOneFileNotFound() {
	os.Args = []string{"", "delete", "--yes", "dummyFolder2/wrongfile", "dummyFolder1/testfile1"}

	output, err := s.captureStderr()
	assert.NoError(s.T(), err)
	assert.Contains(s.T(), output, "Warning: file dummyFolder2/wrongfile does not exist, skipping")

	assert.False(s.T(), s.fileExists("dummyFolder1/testfile1"))
	assert.True(s.T(), s.fileExists("dummyFolder1/testfile2"))
	assert.True(s.T(), s.fileExists("dummyFolder2/testfile1"))
	assert.True(s.T(), s.fileExists("dummyFolder2/testfile2"))
}

func (s *DeleteTestSuite) TestDeleteOneFolder() {
	os.Args = []string{"", "delete", "--yes", "-r", "dummyFolder1"}

	err := deleteCmd.Execute()
	assert.NoError(s.T(), err)

	assert.False(s.T(), s.fileExists("dummyFolder1/testfile1"))
	assert.False(s.T(), s.fileExists("dummyFolder1/testfile2"))
	assert.True(s.T(), s.fileExists("dummyFolder2/testfile1"))
	assert.True(s.T(), s.fileExists("dummyFolder2/testfile2"))
}

func (s *DeleteTestSuite) TestDeleteTwoFolders() {
	os.Args = []string{"", "delete", "--yes", "-r", "dummyFolder1", "dummyFolder2"}

	err := deleteCmd.Execute()
	assert.NoError(s.T(), err)

	for _, file := range s.testFiles {
		assert.False(s.T(), s.fileExists(file))
	}
}

func (s *DeleteTestSuite) TestDeleteFolderNotFound() {
	os.Args = []string{"", "delete", "-r", "wrongFolder"}

	err := deleteCmd.Execute()
	assert.EqualError(s.T(), err, "directories not found: wrongFolder")

	for _, file := range s.testFiles {
		assert.True(s.T(), s.fileExists(file))
	}
}

func (s *DeleteTestSuite) TestDeleteOneFolderNotFound() {
	os.Args = []string{"", "delete", "-r", "dummyFolder1", "wrongFolder"}

	err := deleteCmd.Execute()
	assert.EqualError(s.T(), err, "directories not found: wrongFolder")

	for _, file := range s.testFiles {
		assert.True(s.T(), s.fileExists(file))
	}
}

func (s *DeleteTestSuite) TestDeleteDryRun() {
	os.Args = []string{"", "delete", "--dry-run", "dummyFolder1/testfile1", "dummyFolder2/testfile2"}

	output, err := s.captureStdout()
	assert.NoError(s.T(), err)

	assert.Contains(s.T(), output, "Would delete file: dummyFolder1/testfile1")
	assert.Contains(s.T(), output, "Would delete file: dummyFolder2/testfile2")
	assert.NotContains(s.T(), output, "Deleted file")

	for _, file := range s.testFiles {
		assert.True(s.T(), s.fileExists(file))
	}
}

func (s *DeleteTestSuite) TestDeleteDryRunRecursive() {
	os.Args = []string{"", "delete", "--dry-run", "-r", "dummyFolder1"}

	output, err := s.captureStdout()
	assert.NoError(s.T(), err)

	assert.Contains(s.T(), output, "Would delete file: dummyFolder1/testfile1")
	assert.Contains(s.T(), output, "Would delete file: dummyFolder1/testfile2")
	assert.NotContains(s.T(), output, "dummyFolder2")
	assert.NotContains(s.T(), output, "Deleted file")

	for _, file := range s.testFiles {
		assert.True(s.T(), s.fileExists(file))
	}
}

func (s *DeleteTestSuite) TestDeleteDryRunFileNotFound() {
	os.Args = []string{"", "delete", "--dry-run", "dummyFolder1/testfile1", "dummyFolder2/wrongfile"}

	output, err := s.captureStdout()
	assert.NoError(s.T(), err)

	// Dry-run does not check if the files exist, so both files are listed
	assert.Contains(s.T(), output, "Would delete file: dummyFolder1/testfile1")
	assert.Contains(s.T(), output, "Would delete file: dummyFolder2/wrongfile")

	for _, file := range s.testFiles {
		assert.True(s.T(), s.fileExists(file))
	}
}

func (s *DeleteTestSuite) TestDeleteNoAccessToken() {
	os.Args = []string{"", "delete", "dummyFolder1/testfile1"}
	deleteCmd.Root().Flag("config").Value.Set(s.configPathNoToken)

	err := deleteCmd.Execute()
	assert.EqualError(s.T(), err, "no access token supplied")
	assert.True(s.T(), s.fileExists("dummyFolder1/testfile1"))
}

func (s *DeleteTestSuite) TestDeleteInvalidAccessTokenInEnvVariable() {
	_ = os.Setenv("ACCESSTOKEN", "BadToken")
	os.Args = []string{"", "delete", "dummyFolder1/testfile1"}

	err := deleteCmd.Execute()
	assert.EqualError(s.T(), err, "could not parse token, reason: token contains an invalid number of segments")
	assert.True(s.T(), s.fileExists("dummyFolder1/testfile1"))
}

func (s *DeleteTestSuite) TestDeleteValidAccessTokenInEnvVariable() {
	_ = os.Setenv("ACCESSTOKEN", s.accessToken)
	os.Args = []string{"", "delete", "--yes", "dummyFolder1/testfile1"}
	deleteCmd.Root().Flag("config").Value.Set(s.configPathNoToken)

	err := deleteCmd.Execute()
	assert.NoError(s.T(), err)
	assert.False(s.T(), s.fileExists("dummyFolder1/testfile1"))
}

func (s *DeleteTestSuite) TestDeleteInvalidAccessTokenInFlag() {
	os.Args = []string{"", "delete", "--access-token", "BadToken", "dummyFolder1/testfile1"}

	err := deleteCmd.Execute()
	assert.EqualError(s.T(), err, "could not parse token, reason: token contains an invalid number of segments")
	assert.True(s.T(), s.fileExists("dummyFolder1/testfile1"))
}

func (s *DeleteTestSuite) TestDeleteValidAccessTokenInFlag() {
	os.Args = []string{"", "delete", "--yes", "--access-token", s.accessToken, "dummyFolder1/testfile1"}
	deleteCmd.Root().Flag("config").Value.Set(s.configPathNoToken)

	err := deleteCmd.Execute()
	assert.NoError(s.T(), err)
	assert.False(s.T(), s.fileExists("dummyFolder1/testfile1"))
}

func (s *DeleteTestSuite) TestDeleteAccessTokenFlagOverrulesEnvVariable() {
	_ = os.Setenv("ACCESSTOKEN", "BadToken")
	os.Args = []string{"", "delete", "--yes", "--access-token", s.accessToken, "dummyFolder1/testfile1"}

	err := deleteCmd.Execute()
	assert.NoError(s.T(), err)
	assert.False(s.T(), s.fileExists("dummyFolder1/testfile1"))
}

func (s *DeleteTestSuite) TestDeleteConfirmYes() {
	restoreStdin := s.setStdin("y\n")
	defer restoreStdin()
	os.Args = []string{"", "delete", "dummyFolder1/testfile1"}

	output, err := s.captureStdout()
	assert.NoError(s.T(), err)

	assert.Contains(s.T(), output, "The following files will be deleted:\n  dummyFolder1/testfile1\n")
	assert.Contains(s.T(), output, "Delete 1 file(s)? This cannot be undone. [y/N]: ")
	assert.Contains(s.T(), output, "Deleted file: dummyFolder1/testfile1")
	assert.False(s.T(), s.fileExists("dummyFolder1/testfile1"))
}

func (s *DeleteTestSuite) TestDeleteConfirmNo() {
	restoreStdin := s.setStdin("n\n")
	defer restoreStdin()
	os.Args = []string{"", "delete", "-r", "dummyFolder1"}

	output, err := s.captureStdout()
	assert.EqualError(s.T(), err, "delete cancelled, no files were deleted")

	assert.Contains(s.T(), output, "Delete 2 file(s)? This cannot be undone. [y/N]: ")
	assert.NotContains(s.T(), output, "Deleted file")
	for _, file := range s.testFiles {
		assert.True(s.T(), s.fileExists(file))
	}
}

func (s *DeleteTestSuite) TestDeleteConfirmNoInput() {
	// No input, e.g. when stdin is not a terminal, cancels the deletion
	restoreStdin := s.setStdin("")
	defer restoreStdin()
	os.Args = []string{"", "delete", "dummyFolder1/testfile1"}

	_, err := s.captureStdout()
	assert.EqualError(s.T(), err, "delete cancelled, no files were deleted")
	assert.True(s.T(), s.fileExists("dummyFolder1/testfile1"))
}
