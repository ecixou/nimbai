# Test lab

A small set of real AWS resources to check Nimbai against: the scan, the map,
the audit, the Problem Monitor and webhook notifications. It is meant for a
test account (ours runs on the AWS free plan in eu-north-1) and is removed with
one command.

Nimbai's own read-only access to the account is separate from the lab. To get
it, run `nimbai connect cloudshell --self --host-checks`, paste its output into
CloudShell, then run the two commands it prints. Re-running it is safe.
`--host-checks` adds the read-only document for looking inside the lab server,
which `nimbai scan --profile lab --host-checks` then uses.

## What it creates

| Resource | Why it is there |
|---|---|
| VPC, two public subnets, internet gateway | the network the map draws |
| EC2 `t3.micro` with nginx, Session Manager role, no key pair | a server; later the target of the SSH/SSM checks |
| Security group with SSH open to `0.0.0.0/0` | **deliberate finding**; nobody can log in (no key pair, no passwords) |
| Unattached 1 GiB EBS volume | **deliberate finding**: waste for the cleanup list |
| S3 bucket (private, 30-day expiry) | storage; the server may read and write it |
| SNS topic → SQS queue (+ dead-letter queue) → Lambda → DynamoDB | a connected chain for the map |
| CloudWatch alarms: server CPU, worker errors, dead letters | what the monitor reads |
| optional `db.t4g.micro` PostgreSQL | `WithDatabase=yes`, about 15 USD a month outside the free tier |
| optional Application Load Balancer | `WithLoadBalancer=yes`, about 18 USD a month outside the free tier |
| optional "legacy" EC2 `t3.micro` without an instance role or SSM agent | `LegacySshKey=...` and `LegacySshFrom=x.x.x.x/32`: SSM cannot reach it, so Nimbai checks it over SSH as the user `nimbai` (no sudo, in `systemd-journal`); SSH with a key only, passwords are off. A second server takes the free tier past 750 hours (about 8 USD a month plus 3.6 for its address) |

Without the options it fits the free tier; on the free plan anything above it
comes out of the credits. The public IPv4 address of the server is the one
item AWS bills from the first hour (about 3.6 USD a month).

## Start

In AWS CloudShell (region eu-north-1), upload `nimbai-lab.yaml` or paste it
with a heredoc, then:

```sh
aws cloudformation deploy --region eu-north-1 --stack-name nimbai-lab \
  --template-file nimbai-lab.yaml --capabilities CAPABILITY_IAM
aws cloudformation describe-stacks --region eu-north-1 --stack-name nimbai-lab \
  --query "Stacks[0].Outputs" --output table
```

Options: add `--parameter-overrides WithDatabase=yes WithLoadBalancer=yes`.

For the legacy server, make a key without a passphrase for Nimbai alone
(`ssh-keygen -t ed25519 -N "" -f ~/.nimbai-lab/nimbai_lab_ed25519`), pass its
public half and your address:
`--parameter-overrides "LegacySshKey=$(cat ~/.nimbai-lab/nimbai_lab_ed25519.pub)" LegacySshFrom=203.0.113.7/32`.
Behind CGNAT (Starlink, a mobile link) the outside address is shared and
changes, so a /32 does not hold: give `LegacySshFrom=0.0.0.0/0`, test, and take
the server away afterwards. It takes keys only, so the open port gets scanned
but not entered.
Then in Nimbai, Settings → SSH: host = the `LegacyAddress` output, user
`nimbai`, the private key. `nimbai scan --profile lab --host-checks` shows
`host.check = ok via SSH` on nimbai-lab-legacy. Remove it again by deploying
with `LegacySshKey=""`.

A budget cannot be made by a stack outside us-east-1, so it is a command of its
own. Type your address on the first line yourself:

```sh
EMAIL=you@example.com
ACCT=$(aws sts get-caller-identity --query Account --output text)
aws budgets create-budget --account-id "$ACCT" \
  --budget '{"BudgetName":"nimbai-lab-monthly","BudgetLimit":{"Amount":"5","Unit":"USD"},"TimeUnit":"MONTHLY","BudgetType":"COST"}' \
  --notifications-with-subscribers "[{\"Notification\":{\"NotificationType\":\"ACTUAL\",\"ComparisonOperator\":\"GREATER_THAN\",\"Threshold\":50,\"ThresholdType\":\"PERCENTAGE\"},\"Subscribers\":[{\"SubscriptionType\":\"EMAIL\",\"Address\":\"$EMAIL\"}]},{\"Notification\":{\"NotificationType\":\"FORECASTED\",\"ComparisonOperator\":\"GREATER_THAN\",\"Threshold\":100,\"ThresholdType\":\"PERCENTAGE\"},\"Subscribers\":[{\"SubscriptionType\":\"EMAIL\",\"Address\":\"$EMAIL\"}]}]"
```

## Making problems on purpose

Each of these should appear on the Problems board within a few minutes and,
with a webhook set, be posted once; "resolved" follows ten minutes after it
clears.

```sh
TOPIC=$(aws cloudformation describe-stacks --region eu-north-1 --stack-name nimbai-lab \
  --query "Stacks[0].Outputs[?OutputKey=='Topic'].OutputValue" --output text)

# the worker fails three times, the order lands in the dead-letter queue:
# alarms nimbai-lab-worker-errors and nimbai-lab-dead-letters
aws sns publish --region eu-north-1 --topic-arn "$TOPIC" --message '{"kind":"order","fail":true}'

# a good order (goes to DynamoDB)
aws sns publish --region eu-north-1 --topic-arn "$TOPIC" --message '{"kind":"order","item":"book"}'

# CPU above 80 % on the server for 15 minutes (through Session Manager)
aws ssm send-command --region eu-north-1 --document-name AWS-RunShellScript \
  --targets Key=tag:Name,Values=nimbai-lab-web \
  --parameters 'commands=["for i in 1 2; do timeout 900 sh -c \"while :; do :; done\" & done; wait"]'

# clear the dead letters again
DLQ=$(aws sqs get-queue-url --region eu-north-1 --queue-name nimbai-lab-orders-dlq --query QueueUrl --output text)
aws sqs purge-queue --region eu-north-1 --queue-url "$DLQ"
```

## Remove

```sh
aws cloudformation delete-stack --region eu-north-1 --stack-name nimbai-lab
aws cloudformation wait stack-delete-complete --region eu-north-1 --stack-name nimbai-lab
```

The budget stays (it costs nothing); `aws budgets delete-budget --account-id
"$ACCT" --budget-name nimbai-lab-monthly` removes it.
