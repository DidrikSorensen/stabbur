// Package awssetup creates stabbur's backup bucket and upload-only IAM user in
// AWS without AWS credentials on the server. Two ways are offered:
//
//   - CloudShell: stabbur prints a script; the admin pastes it into AWS
//     CloudShell (already logged in), and pastes the setup code it prints back.
//   - SSO: a device login (link + code approved in the browser) yields
//     short-lived credentials that stabbur uses once, in memory, to do the same.
//
// Both deploy the same CloudFormation stack (template.yaml) and then create an
// access key for the stack's user.
package awssetup

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"text/template"
)

//go:embed template.yaml
var Template string

// Params describe what to create.
type Params struct {
	Stack         string
	Bucket        string
	Region        string
	RetentionDays int
}

var (
	stackRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,127}$`)
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
)

// Validate checks the parameters. They are inserted into a shell script, so
// this is strict on purpose.
func (p Params) Validate() error {
	var errs []error
	if !stackRe.MatchString(p.Stack) {
		errs = append(errs, fmt.Errorf("stack name %q: use letters, digits and '-', starting with a letter", p.Stack))
	}
	if !bucketRe.MatchString(p.Bucket) || strings.Contains(p.Bucket, "..") {
		errs = append(errs, fmt.Errorf("bucket name %q: use 3-63 of a-z, 0-9, '.' and '-'", p.Bucket))
	}
	if !regionRe.MatchString(p.Region) {
		errs = append(errs, fmt.Errorf("region %q is not an AWS region like eu-north-1", p.Region))
	}
	if p.RetentionDays < 1 || p.RetentionDays > 3650 {
		errs = append(errs, fmt.Errorf("retention %d days: use 1-3650", p.RetentionDays))
	}
	return errors.Join(errs...)
}

// Result is what setup needs back from AWS.
type Result struct {
	Bucket string `json:"bucket"`
	Region string `json:"region"`
	Stack  string `json:"stack"`
	KeyID  string `json:"key_id"`
	Secret string `json:"secret"`
}

const codePrefix = "stabbur1:"

// ParseCode decodes the setup code printed by the CloudShell script.
func ParseCode(code string) (Result, error) {
	var r Result
	code = strings.Join(strings.Fields(code), "") // tolerate line breaks from copy/paste
	payload, ok := strings.CutPrefix(code, codePrefix)
	if !ok {
		return r, errors.New("a setup code starts with " + codePrefix)
	}
	data, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return r, errors.New("the setup code is damaged (not base64); copy it again")
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return r, errors.New("the setup code is damaged; copy it again")
	}
	if r.KeyID == "" || r.Secret == "" || r.Bucket == "" || r.Region == "" {
		return r, errors.New("the setup code is incomplete")
	}
	return r, nil
}

// EncodeCode is the inverse of ParseCode (used by tests).
func EncodeCode(r Result) string {
	data, _ := json.Marshal(r)
	return codePrefix + base64.StdEncoding.EncodeToString(data)
}

var scriptTmpl = template.Must(template.New("script").Parse(`# stabbur backup setup for AWS CloudShell.
# Creates CloudFormation stack "{{.P.Stack}}" in {{.P.Region}}: bucket "{{.P.Bucket}}"
# (private, encrypted, versioned, backups expire after {{.P.RetentionDays}} days) and an IAM
# user that can only upload to it. Then it creates an access key for that user
# and prints a setup code to paste back into "stabbur setup".
# It runs in a subshell so a failure does not close your CloudShell session.
(
set -euo pipefail
cat > /tmp/stabbur-backup.yaml <<'STABBUR_TEMPLATE_END'
{{.Template}}STABBUR_TEMPLATE_END
aws cloudformation deploy --region {{.P.Region}} --stack-name {{.P.Stack}} \
  --template-file /tmp/stabbur-backup.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides BucketName={{.P.Bucket}} RetentionDays={{.P.RetentionDays}} \
  --no-fail-on-empty-changeset
user=$(aws cloudformation describe-stacks --region {{.P.Region}} --stack-name {{.P.Stack}} \
  --query "Stacks[0].Outputs[?OutputKey=='UserName'].OutputValue" --output text)
read -r key_id secret < <(aws iam create-access-key --user-name "$user" \
  --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)
code=$(printf '{"bucket":"%s","region":"%s","stack":"%s","key_id":"%s","secret":"%s"}' \
  {{.P.Bucket}} {{.P.Region}} {{.P.Stack}} "$key_id" "$secret" | base64 -w0)
rm -f /tmp/stabbur-backup.yaml
printf '\nDone. Paste this setup code into stabbur setup:\n\n%s%s\n\n' '` + codePrefix + `' "$code"
)
`))

// CloudShellScript returns the script for the CloudShell method.
func CloudShellScript(p Params) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	if strings.Contains(Template, "STABBUR_TEMPLATE_END") {
		return "", errors.New("template contains the heredoc terminator")
	}
	var b strings.Builder
	err := scriptTmpl.Execute(&b, struct {
		P        Params
		Template string
	}{p, Template})
	return b.String(), err
}
