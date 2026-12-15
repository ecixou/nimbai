package aws

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"nimbai/internal/engine"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqsTypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

// Wiring runs after every scanner of a region and connects resources through
// what AWS itself says about them, so the map shows how things are used and
// not only what exists:
//
//   - a queue, stream or table stream that triggers a Lambda function (event
//     source mappings);
//   - a queue and the dead-letter queue it gives up to (redrive policy);
//   - a function and the table, queue, bucket, topic or stream named in its
//     environment variables (compared here, never stored);
//   - edges other scanners recorded with ARNs (an SNS subscription names a
//     queue by ARN, while the queue's node is its URL) are resolved to nodes.
//
// Each lookup runs only when the region has both ends of it.

type wiringAPIs struct {
	esm lambda.ListEventSourceMappingsAPIClient
	sqs interface {
		GetQueueAttributes(ctx context.Context, in *sqs.GetQueueAttributesInput, opts ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error)
	}
}

func (c *collector) wire(ctx context.Context, cfg aws.Config) {
	c.wireWith(ctx, wiringAPIs{esm: lambda.NewFromConfig(cfg), sqs: sqs.NewFromConfig(cfg)})
}

// nodeIndex finds nodes by the names AWS uses for them elsewhere.
type nodeIndex struct {
	byKey  map[string]string            // ID or ARN -> node ID
	byName map[string]map[string]string // node type -> name -> node ID
	fnARNs []string                     // function ARNs, to strip a version or alias
}

func indexNodes(nodes []engine.ResourceNode) nodeIndex {
	ix := nodeIndex{byKey: map[string]string{}, byName: map[string]map[string]string{}}
	for _, n := range nodes {
		ix.byKey[n.ID] = n.ID
		if arn := sqsARN(n); arn != "" {
			ix.byKey[arn] = n.ID
		}
		if a := n.Attrs["arn"]; a != "" {
			ix.byKey[a] = n.ID
		}
		if ix.byName[n.Type] == nil {
			ix.byName[n.Type] = map[string]string{}
		}
		if n.Name != "" {
			ix.byName[n.Type][n.Name] = n.ID
		}
		if n.Type == "aws_lambda_function" {
			ix.fnARNs = append(ix.fnARNs, n.ID)
		}
	}
	return ix
}

// sqsARN turns a queue URL (https://sqs.REGION.amazonaws.com/ACCOUNT/NAME)
// into the queue's ARN, which is how everything else refers to it.
func sqsARN(n engine.ResourceNode) string {
	if n.Type != "aws_sqs_queue" {
		return ""
	}
	u := strings.TrimPrefix(n.ID, "https://")
	parts := strings.Split(u, "/")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "sqs.") {
		return ""
	}
	region := strings.TrimSuffix(strings.TrimPrefix(parts[0], "sqs."), ".amazonaws.com")
	if region == parts[0] || n.Region != "" && region != n.Region {
		region = n.Region
	}
	return "arn:aws:sqs:" + region + ":" + parts[1] + ":" + parts[2]
}

// resolve finds the node an ARN or ID refers to.
func (ix nodeIndex) resolve(ref string) (string, bool) {
	if id, ok := ix.byKey[ref]; ok {
		return id, true
	}
	// a DynamoDB stream belongs to its table
	if i := strings.Index(ref, "/stream/"); i > 0 && strings.Contains(ref, ":dynamodb:") {
		if id, ok := ix.byKey[ref[:i]]; ok {
			return id, true
		}
	}
	// a qualified function ARN (version or alias) belongs to the function
	for _, fn := range ix.fnARNs {
		if strings.HasPrefix(ref, fn+":") {
			return fn, true
		}
	}
	return "", false
}

func (c *collector) wireWith(ctx context.Context, api wiringAPIs) {
	c.mu.Lock()
	nodes := append([]engine.ResourceNode(nil), c.nodes...)
	env := c.fnEnv
	c.fnEnv = nil // done with the values
	c.mu.Unlock()
	ix := indexNodes(nodes)
	count := map[string]int{}
	for _, n := range nodes {
		count[n.Type]++
	}

	if count["aws_lambda_function"] > 0 && api.esm != nil {
		c.wireTriggers(ctx, api.esm, ix)
	}
	if count["aws_sqs_queue"] > 1 && api.sqs != nil {
		c.wireDeadLetters(ctx, api.sqs, nodes, ix)
	}
	c.wireEnv(env, ix)

	// edges recorded by ARN: point them at the nodes
	c.mu.Lock()
	for i, e := range c.edges {
		if id, ok := ix.resolve(e.Source); ok {
			c.edges[i].Source = id
		}
		if id, ok := ix.resolve(e.Target); ok {
			c.edges[i].Target = id
		}
	}
	c.mu.Unlock()
}

func (c *collector) wireTriggers(ctx context.Context, api lambda.ListEventSourceMappingsAPIClient, ix nodeIndex) {
	p := lambda.NewListEventSourceMappingsPaginator(api, &lambda.ListEventSourceMappingsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			c.warn("lambda:event-source-mappings", err)
			return
		}
		for _, m := range page.EventSourceMappings {
			src, ok1 := ix.resolve(aws.ToString(m.EventSourceArn))
			fn, ok2 := ix.resolve(aws.ToString(m.FunctionArn))
			if !ok1 || !ok2 {
				continue // a source this tool does not inventory (Kafka, MQ, ...)
			}
			label := "triggers"
			if st := strings.ToLower(aws.ToString(m.State)); st == "disabled" || st == "disabling" {
				label = "triggers (disabled)"
			}
			c.link(src, fn, label)
		}
	}
}

func (c *collector) wireDeadLetters(ctx context.Context, api interface {
	GetQueueAttributes(ctx context.Context, in *sqs.GetQueueAttributesInput, opts ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error)
}, nodes []engine.ResourceNode, ix nodeIndex) {
	for _, n := range nodes {
		if n.Type != "aws_sqs_queue" {
			continue
		}
		out, err := api.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
			QueueUrl:       aws.String(n.ID),
			AttributeNames: []sqsTypes.QueueAttributeName{sqsTypes.QueueAttributeNameRedrivePolicy},
		})
		if err != nil {
			c.warn("sqs:queue-attributes", err)
			return
		}
		var rp struct {
			Target string `json:"deadLetterTargetArn"`
		}
		if raw := out.Attributes[string(sqsTypes.QueueAttributeNameRedrivePolicy)]; raw != "" && json.Unmarshal([]byte(raw), &rp) == nil {
			if dlq, ok := ix.resolve(rp.Target); ok {
				c.link(n.ID, dlq, "dead letters to")
			}
		}
	}
}

// envHints says which kinds of resource a variable name points at, so that a
// table and a queue that share a name are told apart.
var envHints = []struct {
	words []string
	typ   string
}{
	{[]string{"TABLE", "DYNAMO", "DDB"}, "aws_dynamodb_table"},
	{[]string{"QUEUE", "SQS"}, "aws_sqs_queue"},
	{[]string{"BUCKET", "S3"}, "aws_s3_bucket"},
	{[]string{"TOPIC", "SNS"}, "aws_sns_topic"},
	{[]string{"STREAM", "KINESIS"}, "aws_kinesis_stream"},
	{[]string{"FUNCTION", "LAMBDA"}, "aws_lambda_function"},
}

// wireEnv links a function to resources its environment names exactly: by
// ARN, by queue URL, or by name where the name is unique or the variable name
// says which kind it is. A partial match is never a link.
func (c *collector) wireEnv(env map[string]map[string]string, ix nodeIndex) {
	fns := make([]string, 0, len(env))
	for fn := range env {
		fns = append(fns, fn)
	}
	sort.Strings(fns)
	for _, fn := range fns {
		vars := env[fn]
		keys := make([]string, 0, len(vars))
		for k := range vars {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := strings.TrimSpace(vars[k])
			if len(v) < 3 {
				continue
			}
			target, ok := ix.resolve(v)
			if !ok {
				target, ok = ix.byNameHinted(v, k)
			}
			if ok && target != fn {
				c.link(fn, target, "uses ("+k+")")
			}
		}
	}
}

func (ix nodeIndex) byNameHinted(value, varName string) (string, bool) {
	upper := strings.ToUpper(varName)
	for _, h := range envHints {
		for _, w := range h.words {
			if strings.Contains(upper, w) {
				id, ok := ix.byName[h.typ][value]
				return id, ok
			}
		}
	}
	var found []string
	for _, h := range envHints {
		if id, ok := ix.byName[h.typ][value]; ok {
			found = append(found, id)
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	return "", false // unknown, or more than one kind has that name
}
