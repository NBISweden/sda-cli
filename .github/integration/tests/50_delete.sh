#!/bin/bash
set -e
test_dir=$(dirname "$0")
source "$test_dir/../scripts/checkers.sh"

# inferred from access_key in testing/s3cmd.conf
user=test_dummy.org

# Create files in different folders for testing the deletion
mkdir -p deleteFolder1 deleteFolder2
cp data_files_enc/data_file.c4gh deleteFolder1/data_file1.c4gh
cp data_files_enc/data_file.c4gh deleteFolder1/data_file2.c4gh
cp data_files_enc/data_file.c4gh deleteFolder2/data_file3.c4gh
cp data_files_enc/data_file.c4gh deleteFolder2/data_file4.c4gh

# Upload the two folders and check the files
./sda-cli --config testing/s3cmd.conf upload -r deleteFolder1 deleteFolder2
check_uploaded_file "test/$user/deleteFolder1/data_file1.c4gh" data_file1.c4gh
check_uploaded_file "test/$user/deleteFolder1/data_file2.c4gh" data_file2.c4gh
check_uploaded_file "test/$user/deleteFolder2/data_file3.c4gh" data_file3.c4gh
check_uploaded_file "test/$user/deleteFolder2/data_file4.c4gh" data_file4.c4gh

# Dry-run test: the file is listed but not deleted (success)
output=$(./sda-cli --config testing/s3cmd.conf delete --dry-run deleteFolder1/data_file1.c4gh)
if ! grep -q "Would delete file: deleteFolder1/data_file1.c4gh" <<< "$output"; then
    echo "Dry-run did not list the file: $output"
    exit 1
fi
if ! s3cmd -c testing/directS3 ls "s3://test/$user/deleteFolder1/data_file1.c4gh" | grep -q data_file1.c4gh; then
    echo "Dry-run deleted the file from the s3 backend"
    exit 1
fi
echo "Dry-run listed the file without deleting it"

# Delete test: a file that exists is deleted (success)
output=$(./sda-cli --config testing/s3cmd.conf delete --yes deleteFolder1/data_file1.c4gh)
if ! grep -q "Deleted file: deleteFolder1/data_file1.c4gh" <<< "$output"; then
    echo "Delete did not report the deleted file: $output"
    exit 1
fi
if s3cmd -c testing/directS3 ls "s3://test/$user/deleteFolder1/data_file1.c4gh" | grep -q data_file1.c4gh; then
    echo "File was not deleted from the s3 backend"
    exit 1
fi
echo "Deleted the file from the s3 backend"

# Delete test: a file that does not exist is skipped with a warning (success)
output=$(./sda-cli --config testing/s3cmd.conf delete --yes deleteFolder1/wrongfile.c4gh 2>&1)
if ! grep -q "Warning: file deleteFolder1/wrongfile.c4gh does not exist, skipping" <<< "$output"; then
    echo "No warning for delete of a missing file: $output"
    exit 1
fi
echo "Delete of a missing file was skipped with a warning"

# Delete test: two files where the first does not exist, the second one is still deleted
output=$(./sda-cli --config testing/s3cmd.conf delete --yes deleteFolder1/wrongfile.c4gh deleteFolder1/data_file2.c4gh 2>&1)
if ! grep -q "Warning: file deleteFolder1/wrongfile.c4gh does not exist, skipping" <<< "$output"; then
    echo "No warning for the missing file: $output"
    exit 1
fi
if ! grep -q "Deleted file: deleteFolder1/data_file2.c4gh" <<< "$output"; then
    echo "The existing file was not reported as deleted: $output"
    exit 1
fi
if s3cmd -c testing/directS3 ls "s3://test/$user/deleteFolder1/data_file2.c4gh" | grep -q data_file2.c4gh; then
    echo "The existing file was not deleted from the s3 backend"
    exit 1
fi
echo "Delete with a missing file skipped it and deleted the existing file"

# Recursive delete test: a folder that does not exist should fail
msg=$(./sda-cli --config testing/s3cmd.conf delete -r wrongFolder 2>&1 || true)
if ! grep -q "directories not found: wrongFolder" <<< "$msg"; then
    echo "Wrong error message for recursive delete of a missing folder: $msg"
    exit 1
fi
echo "Recursive delete of a missing folder failed as expected"

# Recursive delete test: all files in a folder that exists are deleted (success)
output=$(./sda-cli --config testing/s3cmd.conf delete --yes -r deleteFolder2)
for file in data_file3.c4gh data_file4.c4gh; do
    if ! grep -q "Deleted file: deleteFolder2/$file" <<< "$output"; then
        echo "Recursive delete did not report the deleted file $file: $output"
        exit 1
    fi
done
if [ -n "$(s3cmd -c testing/directS3 ls "s3://test/$user/deleteFolder2/")" ]; then
    echo "Files in deleteFolder2 were not deleted from the s3 backend"
    exit 1
fi
if ! s3cmd -c testing/directS3 ls "s3://test/$user/deleteFolder1/data_file2.c4gh" | grep -q data_file2.c4gh; then
    echo "Recursive delete removed a file outside deleteFolder2"
    exit 1
fi
echo "Recursively deleted the folder from the s3 backend"

# Confirmation test: answering "n" cancels the delete and keeps the file
msg=$(echo "n" | ./sda-cli --config testing/s3cmd.conf delete deleteFolder1/data_file2.c4gh 2>&1 || true)
if ! grep -q "delete cancelled, no files were deleted" <<< "$msg"; then
    echo "Wrong message when cancelling the delete: $msg"
    exit 1
fi
if ! s3cmd -c testing/directS3 ls "s3://test/$user/deleteFolder1/data_file2.c4gh" | grep -q data_file2.c4gh; then
    echo "The file was deleted even though the delete was cancelled"
    exit 1
fi
echo "Cancelled delete kept the file"

# Confirmation test: answering "y" deletes the file
output=$(echo "y" | ./sda-cli --config testing/s3cmd.conf delete deleteFolder1/data_file2.c4gh)
if ! grep -q "Deleted file: deleteFolder1/data_file2.c4gh" <<< "$output"; then
    echo "Confirmed delete did not report the deleted file: $output"
    exit 1
fi
if s3cmd -c testing/directS3 ls "s3://test/$user/deleteFolder1/data_file2.c4gh" | grep -q data_file2.c4gh; then
    echo "File was not deleted from the s3 backend after confirming"
    exit 1
fi
echo "Confirmed delete removed the file"

# Access token tests: use a config file without a token, so that the token
# must come from the --access-token flag or the ACCESSTOKEN environment variable
token=$(sed -n 's/^access_token=//p' testing/s3cmd.conf)
grep -v '^access_token' testing/s3cmd.conf > testing/s3cmd-no-token.conf

mkdir -p deleteFolder3
cp data_files_enc/data_file.c4gh deleteFolder3/data_file5.c4gh
cp data_files_enc/data_file.c4gh deleteFolder3/data_file6.c4gh
./sda-cli --config testing/s3cmd.conf upload -r deleteFolder3
check_uploaded_file "test/$user/deleteFolder3/data_file5.c4gh" data_file5.c4gh
check_uploaded_file "test/$user/deleteFolder3/data_file6.c4gh" data_file6.c4gh

# Access token test: no token in the flag, the environment variable or the config file
msg=$(./sda-cli --config testing/s3cmd-no-token.conf delete --yes deleteFolder3/data_file5.c4gh 2>&1 || true)
if ! grep -q "no access token supplied" <<< "$msg"; then
    echo "Wrong error message for delete without an access token: $msg"
    exit 1
fi
echo "Delete without an access token failed as expected"

# Access token test: an invalid token in the flag overrules the valid one in the config file
msg=$(./sda-cli --config testing/s3cmd.conf delete --yes --access-token BadToken deleteFolder3/data_file5.c4gh 2>&1 || true)
if ! grep -q "could not parse token" <<< "$msg"; then
    echo "Wrong error message for delete with an invalid token in the flag: $msg"
    exit 1
fi
echo "Delete with an invalid token in the flag failed as expected"

# Access token test: an invalid token in ACCESSTOKEN overrules the valid one in the config file
msg=$(ACCESSTOKEN=BadToken ./sda-cli --config testing/s3cmd.conf delete --yes deleteFolder3/data_file5.c4gh 2>&1 || true)
if ! grep -q "could not parse token" <<< "$msg"; then
    echo "Wrong error message for delete with an invalid token in ACCESSTOKEN: $msg"
    exit 1
fi
echo "Delete with an invalid token in ACCESSTOKEN failed as expected"

if ! s3cmd -c testing/directS3 ls "s3://test/$user/deleteFolder3/data_file5.c4gh" | grep -q data_file5.c4gh; then
    echo "A file was deleted even though the access token was missing or invalid"
    exit 1
fi

# Access token test: a valid token in the flag is used
output=$(./sda-cli --config testing/s3cmd-no-token.conf delete --yes --access-token "$token" deleteFolder3/data_file5.c4gh)
if ! grep -q "Deleted file: deleteFolder3/data_file5.c4gh" <<< "$output"; then
    echo "Delete with a valid token in the flag did not report the deleted file: $output"
    exit 1
fi
if s3cmd -c testing/directS3 ls "s3://test/$user/deleteFolder3/data_file5.c4gh" | grep -q data_file5.c4gh; then
    echo "File was not deleted with a valid token in the flag"
    exit 1
fi
echo "Deleted the file with a valid token in the flag"

# Access token test: a valid token in ACCESSTOKEN is used
output=$(ACCESSTOKEN="$token" ./sda-cli --config testing/s3cmd-no-token.conf delete --yes deleteFolder3/data_file6.c4gh)
if ! grep -q "Deleted file: deleteFolder3/data_file6.c4gh" <<< "$output"; then
    echo "Delete with a valid token in ACCESSTOKEN did not report the deleted file: $output"
    exit 1
fi
if s3cmd -c testing/directS3 ls "s3://test/$user/deleteFolder3/data_file6.c4gh" | grep -q data_file6.c4gh; then
    echo "File was not deleted with a valid token in ACCESSTOKEN"
    exit 1
fi
echo "Deleted the file with a valid token in ACCESSTOKEN"
