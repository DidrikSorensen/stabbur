package awssetup

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var good = Params{Stack: "stabbur-backup-srv1", Bucket: "stabbur-srv1-abc123", Region: "eu-north-1", RetentionDays: 90}

func TestValidate(t *testing.T) {
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []Params{
		{Stack: "x; rm -rf /", Bucket: good.Bucket, Region: good.Region, RetentionDays: 1},
		{Stack: good.Stack, Bucket: "Bad$(id)", Region: good.Region, RetentionDays: 1},
		{Stack: good.Stack, Bucket: "a..b", Region: good.Region, RetentionDays: 1},
		{Stack: good.Stack, Bucket: good.Bucket, Region: "eu-north-1'", RetentionDays: 1},
		{Stack: good.Stack, Bucket: good.Bucket, Region: "mars", RetentionDays: 1},
		{Stack: good.Stack, Bucket: good.Bucket, Region: good.Region, RetentionDays: 0},
	}
	for _, p := range bad {
		if p.Validate() == nil {
			t.Errorf("accepted %+v", p)
		}
		if _, err := CloudShellScript(p); err == nil {
			t.Errorf("script made for %+v", p)
		}
	}
}

func TestCode(t *testing.T) {
	r := Result{Bucket: "b-1", Region: "eu-north-1", Stack: "s", KeyID: "AKIA1", Secret: "abc/+="}
	code := EncodeCode(r)
	// Pasting often adds line breaks or spaces.
	wrapped := code[:20] + "\n  " + code[20:] + " \n"
	got, err := ParseCode(wrapped)
	if err != nil || got != r {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{"", "AKIA", "stabbur1:!!!", "stabbur1:" + "e30=", "stabbur2:" + code[9:]} {
		if _, err := ParseCode(bad); err == nil {
			t.Errorf("ParseCode(%q) accepted", bad)
		}
	}
}

func TestTemplateIsValidYAML(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	cmd := exec.Command("python3", "-c", `import sys, yaml
d = yaml.safe_load(sys.stdin)
assert set(d["Resources"]) == {"Bucket", "BucketPolicy", "UploadUser"}, d["Resources"].keys()
b = d["Resources"]["Bucket"]
assert b["DeletionPolicy"] == "Retain"
assert b["Properties"]["VersioningConfiguration"]["Status"] == "Enabled"
assert all(b["Properties"]["PublicAccessBlockConfiguration"].values())
actions = d["Resources"]["UploadUser"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0]["Action"]
assert sorted(actions) == ["s3:AbortMultipartUpload", "s3:PutObject"], actions
`)
	cmd.Stdin = strings.NewReader(Template)
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "No module named 'yaml'") {
			t.Skip("PyYAML not installed")
		}
		t.Fatalf("%v\n%s", err, out)
	}
}

// fakeAWS stands in for the aws CLI in CloudShell: it logs its arguments and
// answers the two queries the script makes.
const fakeAWS = `#!/bin/sh
echo "$*" >> "$AWS_LOG"
case "$1 $2" in
  "cloudformation deploy") cat > "$TEMPLATE_COPY" < "$(echo "$*" | sed -n 's/.*--template-file \([^ ]*\).*/\1/p')" ;;
  "cloudformation describe-stacks") echo "stabbur-backup-UploadUser-XYZ" ;;
  "iam create-access-key") printf 'AKIAFAKE\tfake/secret+key\n' ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

func TestCloudShellScriptRuns(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	script, err := CloudShellScript(good)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "aws"), []byte(fakeAWS), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = append(os.Environ(),
		"PATH="+dir+":"+os.Getenv("PATH"),
		"AWS_LOG="+filepath.Join(dir, "log"),
		"TEMPLATE_COPY="+filepath.Join(dir, "template.yaml"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	log, _ := os.ReadFile(filepath.Join(dir, "log"))
	for _, want := range []string{
		"cloudformation deploy --region eu-north-1 --stack-name stabbur-backup-srv1",
		"--capabilities CAPABILITY_IAM",
		"BucketName=stabbur-srv1-abc123 RetentionDays=90",
		"iam create-access-key --user-name stabbur-backup-UploadUser-XYZ",
	} {
		if !strings.Contains(string(log), want) {
			t.Errorf("aws calls missing %q:\n%s", want, log)
		}
	}
	tmpl, _ := os.ReadFile(filepath.Join(dir, "template.yaml"))
	if string(tmpl) != Template {
		t.Fatal("template written by the script differs from the embedded one")
	}
	code := regexp.MustCompile(`stabbur1:[A-Za-z0-9+/=]+`).FindString(string(out))
	res, err := ParseCode(code)
	if err != nil {
		t.Fatalf("no valid code in output: %v\n%s", err, out)
	}
	want := Result{Bucket: good.Bucket, Region: good.Region, Stack: good.Stack, KeyID: "AKIAFAKE", Secret: "fake/secret+key"}
	if res != want {
		t.Fatalf("code = %+v, want %+v", res, want)
	}
}

func TestCloudShellScriptFailureKeepsShell(t *testing.T) {
	script, _ := CloudShellScript(good)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "aws"), []byte("#!/bin/sh\necho denied >&2\nexit 254\n"), 0o755)
	// The script runs in a subshell: a failing aws call must not end the
	// surrounding shell, which keeps going to print "still here".
	cmd := exec.Command("bash")
	cmd.Stdin = strings.NewReader(script + "echo still here\n")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "still here") || strings.Contains(string(out), "stabbur1:") {
		t.Fatalf("output:\n%s", out)
	}
}
