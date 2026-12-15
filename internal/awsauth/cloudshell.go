package awsauth

import (
	"fmt"
	"strings"
)

// A CloudShell script is how an account owner lets Nimbai in without
// installing anything: paste one block into AWS CloudShell, read the answer.
// It reads no input (a `read` inside a pasted block swallows the rest of the
// paste), and running the same block again changes nothing.

// CloudShellOptions says what the script creates.
type CloudShellOptions struct {
	// Template is the role template from RoleTemplate.
	Template []byte
	// ExternalID is the ID embedded in the template; the script always sets
	// it, so a newer script replaces an older one's ID.
	ExternalID string
	// Self: Nimbai runs from this same account, so the script also creates
	// the user nimbai-runner, which may only assume the role, with one access
	// key. Otherwise TrustedAccount (Nimbai's account) is trusted and only the
	// role is created: the usual case for a client.
	Self           bool
	TrustedAccount string
	Actions        int // how many read-only actions the role allows, for the comment
	// HostChecks: the template also holds the read-only host check document
	// (AddHostChecks); said in the comment so the owner knows.
	HostChecks bool
	// Code (with Self) ends with one line to paste into Nimbai's Quick start
	// instead of two commands: CodePrefix and base64 of the account, region,
	// role, external ID and the runner's new access key. Each run makes a new
	// key and deletes the runner's older ones, so a lost line is no loss.
	Code bool
}

// CodePrefix starts the line the Quick start script prints.
const CodePrefix = "nimbai:aws:"

// QuickCode is what that line holds.
type QuickCode struct {
	Account string `json:"account"`
	Region  string `json:"region"`
	Role    string `json:"role"`
	Ext     string `json:"ext"`
	KeyID   string `json:"kid"`
	Secret  string `json:"secret"`
}

// RemoveAllCommand undoes the self-account script: the runner's keys, the
// runner and the stack.
const RemoveAllCommand = `for K in $(aws iam list-access-keys --user-name ` + RunnerUser + ` --query 'AccessKeyMetadata[].AccessKeyId' --output text); do aws iam delete-access-key --user-name ` + RunnerUser + ` --access-key-id $K; done; ` +
	`aws iam delete-user-policy --user-name ` + RunnerUser + ` --policy-name assume-nimbai-readonly; aws iam delete-user --user-name ` + RunnerUser + `; ` +
	`aws cloudformation delete-stack --stack-name nimbai-readonly`

// RunnerUser is the IAM user the self-account script creates.
const RunnerUser = "nimbai-runner"

// CloudShellScript returns the block to paste into AWS CloudShell.
func CloudShellScript(o CloudShellOptions) (string, error) {
	if !validExternalID(o.ExternalID) {
		return "", fmt.Errorf("the external ID may use letters, digits and +=,.@:/- (2 to 1224 characters)")
	}
	if !o.Self && !accountRe.MatchString(o.TrustedAccount) {
		return "", fmt.Errorf("the trusted account must be a 12-digit account ID")
	}
	tpl := strings.TrimSpace(string(o.Template))
	if tpl == "" || strings.Contains(tpl, "\nNIMBAI_TEMPLATE\n") {
		return "", fmt.Errorf("no role template")
	}
	trusted := `"$ACCT"`
	if !o.Self {
		trusted = o.TrustedAccount
	}

	var b strings.Builder
	w := func(s string) { b.WriteString(s + "\n") }
	w("cat > nimbai-access.sh <<'NIMBAI_SCRIPT'")
	w("#!/bin/bash")
	if o.Code {
		w("# Nimbai read-only access (Nimbai Quick start). It creates:")
	} else {
		w("# Nimbai read-only access, made by `nimbai connect cloudshell`. It creates:")
	}
	w(fmt.Sprintf("#   - stack nimbai-readonly: a role allowed only %d Describe/List/Get actions,", o.Actions))
	if o.Self {
		w("#     which this account may assume with the external ID below")
		w("#   - user " + RunnerUser + ": may do nothing but assume that role; one access key")
	} else {
		w("#     which only account " + o.TrustedAccount + " (Nimbai) may assume, with the external ID")
	}
	if o.HostChecks {
		w("#   - SSM document NimbaiHostChecks in this region: a fixed script that only reads")
		w("#     disk, memory, load, failed services and recent errors inside servers; the")
		w("#     role may run that document and no other command")
	}
	w("# Nothing else is created or changed. Running it again changes nothing.")
	w("# To remove: aws cloudformation delete-stack --stack-name nimbai-readonly")
	if o.Self {
		w("#   and delete the user " + RunnerUser + " in IAM (its access key first).")
	}
	w("set -euo pipefail")
	w("ACCT=$(aws sts get-caller-identity --query Account --output text)")
	w("REGION=${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}")
	w(`echo "Account $ACCT, region $REGION"`)
	w("EXT='" + o.ExternalID + "'")
	w("cat > nimbai-role.json <<'NIMBAI_TEMPLATE'")
	w(tpl)
	w("NIMBAI_TEMPLATE")
	w("")
	w(`echo "== role (stack nimbai-readonly)"`)
	w(`aws cloudformation deploy --region "$REGION" --stack-name nimbai-readonly --template-file nimbai-role.json \`)
	w(`  --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset \`)
	w(`  --parameter-overrides TrustedAccountId=` + trusted + ` ExternalId="$EXT"`)
	w(`ROLE=$(aws cloudformation describe-stacks --region "$REGION" --stack-name nimbai-readonly \`)
	w(`  --query "Stacks[0].Outputs[?OutputKey=='RoleArn'].OutputValue" --output text)`)
	if !o.Self {
		w("")
		w(`cat <<OUT`)
		w("")
		w("================ done ================")
		w("Send this line back (it is not a secret):")
		w("  ROLE ARN: $ROLE")
		w("")
		w("The role can only read. Remove it whenever you like:")
		w("  aws cloudformation delete-stack --stack-name nimbai-readonly")
		w("======================================")
		w("OUT")
	} else {
		w("")
		w(`echo "== user ` + RunnerUser + `"`)
		w(`aws iam get-user --user-name ` + RunnerUser + ` >/dev/null 2>&1 || aws iam create-user --user-name ` + RunnerUser + ` >/dev/null`)
		w(`aws iam put-user-policy --user-name ` + RunnerUser + ` --policy-name assume-nimbai-readonly \`)
		w(`  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"'"$ROLE"'"}]}'`)
	}
	if o.Self && o.Code {
		w(`# a new key each run; the runner's older keys go, so only the newest line works`)
		w(`for OLD in $(aws iam list-access-keys --user-name ` + RunnerUser + ` --query 'AccessKeyMetadata[].AccessKeyId' --output text); do`)
		w(`  aws iam delete-access-key --user-name ` + RunnerUser + ` --access-key-id "$OLD"`)
		w(`done`)
		w(`read -r KID KSECRET < <(aws iam create-access-key --user-name ` + RunnerUser + ` \`)
		w(`  --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)`)
		w(`CODE=$(printf '{"account":"%s","region":"%s","role":"%s","ext":"%s","kid":"%s","secret":"%s"}' \`)
		w(`  "$ACCT" "$REGION" "$ROLE" "$EXT" "$KID" "$KSECRET" | base64 -w0)`)
		w("")
		w(`cat <<OUT`)
		w("")
		w("================ done ================")
		w("Copy the line below into Nimbai (Setup, Quick start). It holds a key that can")
		w("only read this account, through the role above. Paste it nowhere else.")
		w("")
		w(CodePrefix + "$CODE")
		w("")
		w("OUT")
		w(`cat <<'OUT'`) // quoted: the command is shown, not run
		w("To remove everything later, paste this here:")
		w("  " + RemoveAllCommand)
		w("======================================")
		w("OUT")
	} else if o.Self {
		w(`KID=$(aws iam list-access-keys --user-name ` + RunnerUser + ` --query 'AccessKeyMetadata[0].AccessKeyId' --output text)`)
		w(`KSECRET=""`)
		w(`if [ "$KID" = "None" ] || [ -z "$KID" ]; then`)
		w(`  read -r KID KSECRET < <(aws iam create-access-key --user-name ` + RunnerUser + ` \`)
		w(`    --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)`)
		w(`fi`)
		w("")
		w(`cat <<OUT`)
		w("")
		w("================ done ================")
		w("On your computer, in Nimbai (Settings, or these two commands):")
		w("  nimbai connect keys runner --access-key-id $KID")
		w("  nimbai connect role lab --source runner --role-arn $ROLE --external-id $EXT")
		w("OUT")
		w(`if [ -n "$KSECRET" ]; then`)
		w(`  cat <<OUT`)
		w("")
		w("The first command asks for the secret key. It is shown only now; give it to")
		w("nobody, paste it only into Nimbai:")
		w("  SECRET KEY: $KSECRET")
		w("OUT")
		w(`else`)
		w(`  echo "The user already had a key ($KID); its secret was shown when it was made."`)
		w(`  echo "Lost it? Delete that key in IAM and run this again for a new one."`)
		w(`fi`)
		w(`echo "======================================"`)
	}
	w("NIMBAI_SCRIPT")
	w("bash nimbai-access.sh")
	return b.String(), nil
}
