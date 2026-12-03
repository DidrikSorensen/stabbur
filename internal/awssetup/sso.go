package awssetup

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cfntypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	oidctypes "github.com/aws/aws-sdk-go-v2/service/ssooidc/types"
)

// Session is a logged-in IAM Identity Center (SSO) session. The token lives
// in memory only.
type Session struct {
	region string
	token  string
}

// DeviceLogin runs the OAuth device flow: show is called with the URL (which
// already contains the code) and the code; the function returns once the user
// has approved in the browser.
func DeviceLogin(ctx context.Context, startURL, region string, show func(url, code string)) (*Session, error) {
	oidc := ssooidc.NewFromConfig(aws.Config{Region: region})
	reg, err := oidc.RegisterClient(ctx, &ssooidc.RegisterClientInput{
		ClientName: aws.String("stabbur-setup"),
		ClientType: aws.String("public"),
	})
	if err != nil {
		return nil, fmt.Errorf("register with IAM Identity Center in %s: %w", region, err)
	}
	dev, err := oidc.StartDeviceAuthorization(ctx, &ssooidc.StartDeviceAuthorizationInput{
		ClientId:     reg.ClientId,
		ClientSecret: reg.ClientSecret,
		StartUrl:     aws.String(startURL),
	})
	if err != nil {
		return nil, fmt.Errorf("start device login (check the start URL and region): %w", err)
	}
	show(aws.ToString(dev.VerificationUriComplete), aws.ToString(dev.UserCode))

	interval := time.Duration(max(dev.Interval, 1)) * time.Second
	deadline := time.Now().Add(time.Duration(dev.ExpiresIn) * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
		tok, err := oidc.CreateToken(ctx, &ssooidc.CreateTokenInput{
			ClientId:     reg.ClientId,
			ClientSecret: reg.ClientSecret,
			GrantType:    aws.String("urn:ietf:params:oauth:grant-type:device_code"),
			DeviceCode:   dev.DeviceCode,
		})
		var pending *oidctypes.AuthorizationPendingException
		var slow *oidctypes.SlowDownException
		switch {
		case err == nil:
			return &Session{region: region, token: aws.ToString(tok.AccessToken)}, nil
		case errors.As(err, &pending):
		case errors.As(err, &slow):
			interval += 5 * time.Second
		default:
			return nil, fmt.Errorf("device login: %w", err)
		}
	}
	return nil, errors.New("the login code expired before it was approved")
}

// Account is an AWS account the SSO user can access.
type Account struct{ ID, Name string }

// Accounts lists the accounts available to the session.
func (s *Session) Accounts(ctx context.Context) ([]Account, error) {
	c := sso.NewFromConfig(aws.Config{Region: s.region})
	var out []Account
	p := sso.NewListAccountsPaginator(c, &sso.ListAccountsInput{AccessToken: aws.String(s.token)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range page.AccountList {
			out = append(out, Account{ID: aws.ToString(a.AccountId), Name: aws.ToString(a.AccountName)})
		}
	}
	return out, nil
}

// Roles lists the roles the session may assume in an account.
func (s *Session) Roles(ctx context.Context, accountID string) ([]string, error) {
	c := sso.NewFromConfig(aws.Config{Region: s.region})
	var out []string
	p := sso.NewListAccountRolesPaginator(c, &sso.ListAccountRolesInput{AccessToken: aws.String(s.token), AccountId: aws.String(accountID)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range page.RoleList {
			out = append(out, aws.ToString(r.RoleName))
		}
	}
	return out, nil
}

// Credentials returns short-lived credentials for a role. They are never written to disk.
func (s *Session) Credentials(ctx context.Context, accountID, role string) (aws.CredentialsProvider, error) {
	c := sso.NewFromConfig(aws.Config{Region: s.region})
	out, err := c.GetRoleCredentials(ctx, &sso.GetRoleCredentialsInput{
		AccessToken: aws.String(s.token), AccountId: aws.String(accountID), RoleName: aws.String(role),
	})
	if err != nil {
		return nil, err
	}
	rc := out.RoleCredentials
	return credentials.NewStaticCredentialsProvider(aws.ToString(rc.AccessKeyId), aws.ToString(rc.SecretAccessKey), aws.ToString(rc.SessionToken)), nil
}

// Deploy creates (or updates) the stack with the given credentials and creates
// an access key for its upload user. progress receives status lines.
func Deploy(ctx context.Context, creds aws.CredentialsProvider, p Params, progress func(string)) (Result, error) {
	if err := p.Validate(); err != nil {
		return Result{}, err
	}
	cfg := aws.Config{Region: p.Region, Credentials: creds}
	cfn := cloudformation.NewFromConfig(cfg)
	params := []cfntypes.Parameter{
		{ParameterKey: aws.String("BucketName"), ParameterValue: aws.String(p.Bucket)},
		{ParameterKey: aws.String("RetentionDays"), ParameterValue: aws.String(strconv.Itoa(p.RetentionDays))},
	}
	caps := []cfntypes.Capability{cfntypes.CapabilityCapabilityIam}

	existing, err := cfn.DescribeStacks(ctx, &cloudformation.DescribeStacksInput{StackName: aws.String(p.Stack)})
	exists := err == nil && len(existing.Stacks) > 0
	if exists {
		progress("Updating CloudFormation stack " + p.Stack + " …")
		_, err = cfn.UpdateStack(ctx, &cloudformation.UpdateStackInput{
			StackName: aws.String(p.Stack), TemplateBody: aws.String(Template), Parameters: params, Capabilities: caps,
		})
		if err != nil && strings.Contains(err.Error(), "No updates are to be performed") {
			progress("Stack is already up to date.")
		} else if err != nil {
			return Result{}, fmt.Errorf("update stack: %w", err)
		} else if err := cloudformation.NewStackUpdateCompleteWaiter(cfn).Wait(ctx,
			&cloudformation.DescribeStacksInput{StackName: aws.String(p.Stack)}, 15*time.Minute); err != nil {
			return Result{}, fmt.Errorf("stack update failed: %s", failureReason(ctx, cfn, p.Stack, err))
		}
	} else {
		progress("Creating CloudFormation stack " + p.Stack + " (about a minute) …")
		created, err := cfn.CreateStack(ctx, &cloudformation.CreateStackInput{
			StackName: aws.String(p.Stack), TemplateBody: aws.String(Template), Parameters: params, Capabilities: caps,
			OnFailure: cfntypes.OnFailureDelete,
		})
		if err != nil {
			return Result{}, fmt.Errorf("create stack: %w", err)
		}
		if err := cloudformation.NewStackCreateCompleteWaiter(cfn).Wait(ctx,
			&cloudformation.DescribeStacksInput{StackName: aws.String(p.Stack)}, 15*time.Minute); err != nil {
			// The failed stack is deleted again; its events are still readable by stack ID.
			return Result{}, fmt.Errorf("stack creation failed: %s", failureReason(ctx, cfn, aws.ToString(created.StackId), err))
		}
	}

	out, err := cfn.DescribeStacks(ctx, &cloudformation.DescribeStacksInput{StackName: aws.String(p.Stack)})
	if err != nil || len(out.Stacks) == 0 {
		return Result{}, fmt.Errorf("read stack outputs: %w", err)
	}
	var user string
	for _, o := range out.Stacks[0].Outputs {
		if aws.ToString(o.OutputKey) == "UserName" {
			user = aws.ToString(o.OutputValue)
		}
	}
	if user == "" {
		return Result{}, errors.New("stack has no UserName output")
	}
	progress("Creating an access key for " + user + " …")
	key, err := iam.NewFromConfig(cfg).CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String(user)})
	if err != nil {
		return Result{}, fmt.Errorf("create access key: %w", err)
	}
	return Result{
		Bucket: p.Bucket, Region: p.Region, Stack: p.Stack,
		KeyID: aws.ToString(key.AccessKey.AccessKeyId), Secret: aws.ToString(key.AccessKey.SecretAccessKey),
	}, nil
}

// failureReason finds the first failed resource event of a stack.
func failureReason(ctx context.Context, cfn *cloudformation.Client, stack string, waitErr error) string {
	ev, err := cfn.DescribeStackEvents(ctx, &cloudformation.DescribeStackEventsInput{StackName: aws.String(stack)})
	if err != nil {
		return waitErr.Error()
	}
	reason := waitErr.Error()
	for _, e := range ev.StackEvents { // newest first; keep the oldest failure
		if strings.HasSuffix(string(e.ResourceStatus), "_FAILED") && aws.ToString(e.ResourceStatusReason) != "" {
			reason = aws.ToString(e.LogicalResourceId) + ": " + aws.ToString(e.ResourceStatusReason)
		}
	}
	return reason
}
