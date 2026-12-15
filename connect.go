package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"text/tabwriter"

	"nimbai/internal/app"
	awsDiscovery "nimbai/internal/aws"
	"nimbai/internal/awsauth"
	"nimbai/internal/settings"

	"golang.org/x/term"
)

const connectUsage = `usage: nimbai connect COMMAND [NAME] [flags]

Ways into an AWS account besides the profiles of the AWS CLI (those keep
working as they are). A connection name is used like a profile name:
  nimbai scan --profile NAME, and in the web app's profile list.

  gcp NAME --project ID [--as SA]  a Google Cloud project (see: nimbai connect gcp)
  list                          connections and AWS CLI profiles
  sso NAME --start-url URL --sso-region REGION [--account ID --role NAME]
                                sign in through the browser (IAM Identity Center)
  login NAME                    sign in again when the SSO session has expired
  keys NAME --access-key-id AKIA...
                                an IAM user's access key; the secret is asked for
                                (or read from standard input) and stored privately
  role NAME --role-arn ARN [--external-id ID] [--source PROFILE|CONNECTION]
                                assume a role, usually in a client's account
  template [--trusted-account ID | --source NAME] [--external-id ID] [--watch]
                                CloudFormation template for that role, read-only
  cloudshell [--self | --trusted-account ID | --source NAME] [--external-id ID]
                                one block to paste into AWS CloudShell that makes
                                the role (and with --self, a user that may only
                                assume it, with an access key); safe to run again
  test NAME                     check the credentials (sts:GetCallerIdentity)
  remove NAME                   delete a connection and what is stored for it

Common flags: --home DIR (default ~/.nimbai), --region REGION (default region).
`

// newConnections opens the connections kept in dir.
func newConnections(dir string) *awsauth.Manager {
	m := awsauth.New(dir, settings.NewStore(dir))
	m.Profiles = awsDiscovery.ListProfiles
	return m
}

// useConnections makes connection names usable as profiles for this run.
func useConnections(dir string) *awsauth.Manager {
	if dir == "" {
		d, err := settings.DefaultDir()
		if err != nil {
			return nil
		}
		dir = d
	}
	m := newConnections(dir)
	awsDiscovery.SetCredentialSource(m)
	return m
}

func runConnect(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(os.Stderr, connectUsage)
		return exitUsage
	}
	cmd, rest := args[0], args[1:]
	if cmd == "gcp" {
		return runConnectGCP(rest)
	}
	name := ""
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		name, rest = rest[0], rest[1:]
	}
	fs := flag.NewFlagSet("connect "+cmd, flag.ContinueOnError)
	home := fs.String("home", "", "data directory (default ~/.nimbai)")
	region := fs.String("region", "", "default region for this connection")
	startURL := fs.String("start-url", "", "AWS access portal URL, e.g. https://my-org.awsapps.com/start")
	ssoRegion := fs.String("sso-region", "", "region where IAM Identity Center is enabled")
	account := fs.String("account", "", "account ID to open after signing in")
	role := fs.String("role", "", "permission set (role) to use in that account")
	noBrowser := fs.Bool("no-browser", false, "only print the sign-in address")
	keyID := fs.String("access-key-id", "", "access key ID (AKIA...)")
	roleARN := fs.String("role-arn", "", "ARN of the role to assume")
	extID := fs.String("external-id", "", "external ID the role demands")
	source := fs.String("source", "", "profile or connection whose credentials assume the role")
	trusted := fs.String("trusted-account", "", "account that may assume the role (where Nimbai runs)")
	withWatch := fs.Bool("watch", false, "also allow what the live Problem Monitor reads")
	out := fs.String("out", "", "write the template to this file instead of standard output")
	self := fs.Bool("self", false, "cloudshell: Nimbai runs from the same account (also make the user nimbai-runner)")
	hostChecks := fs.Bool("host-checks", false, "template, cloudshell: also let Nimbai run its fixed read-only check inside servers (SSM)")
	if err := fs.Parse(rest); err != nil {
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected %q (the name comes right after the command)\n", fs.Arg(0))
		return exitUsage
	}
	needName := map[string]bool{"sso": true, "login": true, "keys": true, "role": true, "test": true, "remove": true}
	if needName[cmd] && name == "" {
		fmt.Fprintf(os.Stderr, "error: nimbai connect %s needs a NAME\n", cmd)
		return exitUsage
	}
	m := useConnections(*home)
	if m == nil {
		fmt.Fprintln(os.Stderr, "error: cannot find the home directory; pass --home")
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var err error
	switch cmd {
	case "list":
		err = connectList(ctx, m)
	case "sso":
		c := awsauth.Connection{Name: name, Method: awsauth.MethodSSO, Region: *region, StartURL: strings.TrimRight(*startURL, "/"), SSORegion: *ssoRegion, AccountID: *account, RoleName: *role}
		if err = m.Save(c, ""); err == nil {
			err = connectSignIn(ctx, m, name, !*noBrowser)
		}
		if err == nil {
			err = connectPickRole(ctx, m, name, os.Stdin)
		}
		if err == nil {
			err = connectTest(ctx, m, name)
		}
	case "login":
		err = connectSignIn(ctx, m, name, !*noBrowser)
		if err == nil {
			err = connectPickRole(ctx, m, name, os.Stdin)
		}
	case "keys":
		var secret string
		if secret, err = readSecret("Secret access key: "); err == nil {
			c := awsauth.Connection{Name: name, Method: awsauth.MethodKeys, Region: *region, AccessKeyID: strings.TrimSpace(*keyID)}
			if err = m.Save(c, secret); err == nil {
				fmt.Fprintln(os.Stderr, "[i] Saved. An access key does not expire: prefer SSO or a role where you can, and rotate this key.")
				err = connectTest(ctx, m, name)
			}
		}
	case "role":
		c := awsauth.Connection{Name: name, Method: awsauth.MethodRole, Region: *region, RoleARN: strings.TrimSpace(*roleARN), ExternalID: strings.TrimSpace(*extID), Source: *source}
		if err = m.Save(c, ""); err == nil {
			if c.ExternalID == "" {
				fmt.Fprintln(os.Stderr, "[!] No external ID: anyone the role trusts can use it. For a client's account, use one (see nimbai connect template).")
			}
			err = connectTest(ctx, m, name)
		}
	case "template":
		err = connectTemplate(ctx, *trusted, *source, *extID, *withWatch, *hostChecks, *out)
	case "cloudshell":
		err = connectCloudShell(ctx, *self, *hostChecks, *trusted, *source, *extID, *out)
	case "test":
		err = connectTest(ctx, m, name)
	case "remove":
		if err = m.Remove(name); err == nil {
			fmt.Printf("Removed %s.\n", name)
		}
	default:
		fmt.Fprint(os.Stderr, connectUsage)
		return exitUsage
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		if errors.Is(err, awsauth.ErrSignInNeeded) {
			fmt.Fprintf(os.Stderr, "Sign in with: nimbai connect login %s\n", name)
		}
		return exitError
	}
	return exitOK
}

func connectList(ctx context.Context, m *awsauth.Manager) error {
	cs, err := m.List()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tMETHOD\tDETAILS\tSTATE")
	for _, c := range cs {
		details, state := "", "ready"
		switch c.Method {
		case awsauth.MethodSSO:
			details = c.StartURL
			if c.AccountID != "" {
				details += " " + c.AccountID + "/" + c.RoleName
			} else {
				state = "choose an account"
			}
			if !m.SignedIn(c.Name) {
				state = "sign-in needed"
			}
		case awsauth.MethodKeys:
			details = c.AccessKeyID
		case awsauth.MethodRole:
			details = c.RoleARN
			if c.Source != "" {
				details += " via " + c.Source
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", c.Name, c.Method, details, state)
	}
	ps, _ := awsDiscovery.ListProfiles()
	for _, p := range ps {
		fmt.Fprintf(w, "%s\tprofile\t~/.aws/config\t\n", p)
	}
	if len(cs) == 0 && len(ps) == 0 {
		fmt.Fprintln(w, "(none yet)\t\t\t")
	}
	return w.Flush()
}

func connectSignIn(ctx context.Context, m *awsauth.Manager, name string, browser bool) error {
	dl, err := m.StartLogin(ctx, name)
	if err != nil {
		return err
	}
	fmt.Println("Open this address in a browser (on any device) and approve the sign-in:")
	fmt.Println("  " + dl.URL)
	fmt.Printf("The page should show the code %s.\n", dl.Code)
	if browser {
		openBrowser(dl.URL)
	}
	fmt.Println("Waiting for approval... (Ctrl+C to give up)")
	if err := dl.Wait(ctx); err != nil {
		return err
	}
	fmt.Println("Signed in.")
	return nil
}

// connectPickRole sets the account and role of an SSO connection that has
// none yet: chosen automatically when there is only one, asked otherwise.
func connectPickRole(ctx context.Context, m *awsauth.Manager, name string, in io.Reader) error {
	c, _, err := m.Get(name)
	if err != nil || (c.AccountID != "" && c.RoleName != "") {
		return err
	}
	accts, err := m.Accounts(ctx, name)
	if err != nil {
		return err
	}
	type choice struct{ acct, name, role string }
	var choices []choice
	for _, a := range accts {
		if c.AccountID != "" && a.ID != c.AccountID {
			continue
		}
		for _, r := range a.Roles {
			if c.RoleName == "" || r == c.RoleName {
				choices = append(choices, choice{a.ID, a.Name, r})
			}
		}
	}
	var pick choice
	switch len(choices) {
	case 0:
		return fmt.Errorf("this sign-in gives access to no matching account and role")
	case 1:
		pick = choices[0]
	default:
		for i, ch := range choices {
			fmt.Printf("  %2d  %s  %-24s %s\n", i+1, ch.acct, ch.name, ch.role)
		}
		fmt.Print("Which one? ")
		line, _ := bufio.NewReader(in).ReadString('\n')
		n, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil || n < 1 || n > len(choices) {
			return fmt.Errorf("no choice made; run nimbai connect login %s again, or pass --account and --role", name)
		}
		pick = choices[n-1]
	}
	c.AccountID, c.RoleName = pick.acct, pick.role
	fmt.Printf("Using %s (%s) as %s.\n", pick.acct, pick.name, pick.role)
	return m.Save(c, "")
}

func connectTest(ctx context.Context, m *awsauth.Manager, name string) error {
	id, err := m.Test(ctx, name)
	if err != nil {
		return fmt.Errorf("the connection is saved but does not work yet: %w", err)
	}
	fmt.Printf("%s works: account %s, %s\n", name, id.Account, id.ARN)
	return nil
}

func connectTemplate(ctx context.Context, trusted, source, extID string, withWatch, hostChecks bool, out string) error {
	newID := extID == ""
	res, err := roleTemplateHook(ctx, app.TemplateRequest{TrustedAccount: trusted, Source: source, ExternalID: extID, Watch: withWatch, HostChecks: hostChecks})
	if err != nil {
		return err
	}
	_, n, _ := policyDoc("", "", true, withWatch)
	tpl, trusted, extID := []byte(res.Template), res.TrustedAccount, res.ExternalID
	if out != "" {
		if err := os.WriteFile(out, append(tpl, '\n'), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Wrote %s.\n", out)
	} else {
		fmt.Println(string(tpl))
	}
	file := out
	if file == "" {
		file = "nimbai-role.json"
	}
	fmt.Fprintf(os.Stderr, `[i] A role with %d read-only actions, which only account %s may assume, with the external ID.
    External ID: %s%s
    The account owner creates it in CloudFormation (console: Create stack, upload the file), or:
      aws cloudformation deploy --template-file %s --stack-name nimbai-readonly --capabilities CAPABILITY_IAM
    and sends back the RoleArn output. Then:
      nimbai connect role NAME --role-arn <RoleArn> --external-id %s
`, n, trusted, extID, map[bool]string{true: "   (new; keep it, it is not stored anywhere else)"}[newID], file, extID)
	return nil
}

// connectCloudShell prints the block an account owner pastes into AWS
// CloudShell. It allows what the scan and the live monitor read.
func connectCloudShell(ctx context.Context, self, hostChecks bool, trusted, source, extID, out string) error {
	if self && (trusted != "" || source != "") {
		return fmt.Errorf("--self means this same account; leave out --trusted-account and --source")
	}
	s, ext, err := cloudShellHook(ctx, self, hostChecks, trusted, source, extID)
	if err != nil {
		return err
	}
	if out != "" {
		if err := os.WriteFile(out, []byte(s), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Wrote %s.\n", out)
	} else {
		fmt.Print(s)
	}
	if self {
		fmt.Fprintf(os.Stderr, "[i] Paste it into AWS CloudShell in the account to be checked; it ends with the two commands to run here.\n    External ID: %s\n", ext)
	} else {
		fmt.Fprintf(os.Stderr, "[i] Send it to the account owner; they paste it into AWS CloudShell and send back the ROLE ARN. Then:\n      nimbai connect role NAME --role-arn <ROLE ARN> --external-id %s", ext)
		if source != "" {
			fmt.Fprintf(os.Stderr, " --source %s", source)
		}
		fmt.Fprintln(os.Stderr)
		if extID == "" {
			fmt.Fprintln(os.Stderr, "    The external ID is new: keep it, it is not stored anywhere else until you add the connection.")
		}
	}
	return nil
}

// cloudShellHook makes the CloudShell block and returns it with its external ID.
func cloudShellHook(ctx context.Context, self, hostChecks bool, trusted, source, extID string) (string, string, error) {
	q := app.TemplateRequest{TrustedAccount: trusted, Source: source, ExternalID: extID, Watch: true, HostChecks: hostChecks}
	if self {
		q.TrustedAccount = "000000000000" // replaced by the account the script runs in
	}
	res, err := roleTemplateHook(ctx, q)
	if err != nil {
		return "", "", err
	}
	_, n, _ := policyDoc("", "", true, true)
	s, err := awsauth.CloudShellScript(awsauth.CloudShellOptions{Template: []byte(res.Template), ExternalID: res.ExternalID, Self: self, TrustedAccount: res.TrustedAccount, Actions: n, HostChecks: hostChecks})
	return s, res.ExternalID, err
}

// readSecret reads a line without echo from a terminal, or plainly from a
// pipe (so a secret can come from a password manager).
func readSecret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("no secret access key on standard input")
	}
	return strings.TrimSpace(line), nil
}

// quickStartAWS is the Quick start block: the same role as --self, plus a
// runner user whose new key comes back inside one line for the app.
func quickStartAWS(ctx context.Context, hostChecks bool) (string, error) {
	res, err := roleTemplateHook(ctx, app.TemplateRequest{TrustedAccount: "000000000000", Watch: true, HostChecks: hostChecks})
	if err != nil {
		return "", err
	}
	_, n, _ := policyDoc("", "", true, true)
	return awsauth.CloudShellScript(awsauth.CloudShellOptions{Template: []byte(res.Template), ExternalID: res.ExternalID,
		Self: true, Code: true, Actions: n, HostChecks: hostChecks})
}
