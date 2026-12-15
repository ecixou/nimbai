package aws

import (
	"context"
	"sort"
	"strings"
	"testing"

	"nimbai/internal/engine"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdaTypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snsTypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
)

type fakeESM struct {
	maps []lambdaTypes.EventSourceMappingConfiguration
}

func (f fakeESM) ListEventSourceMappings(context.Context, *lambda.ListEventSourceMappingsInput, ...func(*lambda.Options)) (*lambda.ListEventSourceMappingsOutput, error) {
	return &lambda.ListEventSourceMappingsOutput{EventSourceMappings: f.maps}, nil
}

type fakeQueueAttrs map[string]string // queue URL -> redrive policy

func (f fakeQueueAttrs) GetQueueAttributes(_ context.Context, in *sqs.GetQueueAttributesInput, _ ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error) {
	out := &sqs.GetQueueAttributesOutput{Attributes: map[string]string{}}
	if rp := f[aws.ToString(in.QueueUrl)]; rp != "" {
		out.Attributes["RedrivePolicy"] = rp
	}
	return out, nil
}

type fakeSNS struct {
	topics []string
	subs   []snsTypes.Subscription
}

func (f fakeSNS) ListTopics(context.Context, *sns.ListTopicsInput, ...func(*sns.Options)) (*sns.ListTopicsOutput, error) {
	out := &sns.ListTopicsOutput{}
	for _, t := range f.topics {
		out.Topics = append(out.Topics, snsTypes.Topic{TopicArn: aws.String(t)})
	}
	return out, nil
}

func (f fakeSNS) ListSubscriptions(context.Context, *sns.ListSubscriptionsInput, ...func(*sns.Options)) (*sns.ListSubscriptionsOutput, error) {
	return &sns.ListSubscriptionsOutput{Subscriptions: f.subs}, nil
}

func (f fakeSNS) ListTagsForResource(context.Context, *sns.ListTagsForResourceInput, ...func(*sns.Options)) (*sns.ListTagsForResourceOutput, error) {
	return &sns.ListTagsForResourceOutput{Tags: []snsTypes.Tag{{Key: aws.String("Owner"), Value: aws.String("team-a")}}}, nil
}

const (
	wAcct    = "246813579024"
	wQueue   = "https://sqs.eu-north-1.amazonaws.com/" + wAcct + "/orders"
	wDlq     = "https://sqs.eu-north-1.amazonaws.com/" + wAcct + "/orders-dlq"
	wTable   = "arn:aws:dynamodb:eu-north-1:" + wAcct + ":table/orders"
	wFn      = "arn:aws:lambda:eu-north-1:" + wAcct + ":function:worker"
	wTopic   = "arn:aws:sns:eu-north-1:" + wAcct + ":events"
	wBucket  = "arn:aws:s3:::assets-1"
	wQueueRN = "arn:aws:sqs:eu-north-1:" + wAcct + ":orders"
)

func edgeList(c *collector) []string {
	var out []string
	for _, e := range c.edges {
		out = append(out, lastToken(e.Source)+" -"+e.Label+"-> "+lastToken(e.Target))
	}
	sort.Strings(out)
	return out
}

// The lab: a topic delivers to a queue, the queue triggers a function and
// gives up to a dead-letter queue, the function writes to a table named in
// its environment. The table and the queue share a name.
func TestWiringConnectsTheLab(t *testing.T) {
	c := newTestCollector()
	for _, n := range []engine.ResourceNode{
		{ID: wQueue, Name: "orders", Type: "aws_sqs_queue", Region: "eu-north-1"},
		{ID: wDlq, Name: "orders-dlq", Type: "aws_sqs_queue", Region: "eu-north-1"},
		{ID: wTable, Name: "orders", Type: "aws_dynamodb_table"},
		{ID: wFn, Name: "worker", Type: "aws_lambda_function"},
		{ID: wBucket, Name: "assets-1", Type: "aws_s3_bucket"},
	} {
		c.add(n)
	}
	scanSNSWith(context.Background(), fakeSNS{
		topics: []string{wTopic},
		subs: []snsTypes.Subscription{
			{TopicArn: aws.String(wTopic), Protocol: aws.String("sqs"), Endpoint: aws.String(wQueueRN)},
			{TopicArn: aws.String(wTopic), Protocol: aws.String("email"), Endpoint: aws.String("ops@example.com")},
		},
	}, fakeMD{}, c)
	c.setEnv(wFn, map[string]string{
		"TABLE":       "orders",         // a table and a queue share the name: the variable name decides
		"ASSETS":      "assets-1",       // unique name: no hint needed
		"DB_PASSWORD": "hunter2-secret", // matches nothing, and must not appear anywhere
		"REGION":      "eu",             // too short to mean anything
	})
	c.wireWith(context.Background(), wiringAPIs{
		esm: fakeESM{maps: []lambdaTypes.EventSourceMappingConfiguration{
			{EventSourceArn: aws.String(wQueueRN), FunctionArn: aws.String(wFn + ":live"), State: aws.String("Enabled")},
			{EventSourceArn: aws.String("arn:aws:kafka:eu-north-1:" + wAcct + ":cluster/x"), FunctionArn: aws.String(wFn)},
		}},
		sqs: fakeQueueAttrs{wQueue: `{"deadLetterTargetArn":"arn:aws:sqs:eu-north-1:` + wAcct + `:orders-dlq","maxReceiveCount":3}`},
	})
	want := []string{
		"events -delivers to-> orders",
		"orders -dead letters to-> orders-dlq",
		"orders -triggers-> worker",
		"worker -uses (ASSETS)-> assets-1",
		"worker -uses (TABLE)-> orders", // the table: its ARN ends in table/orders
	}
	got := edgeList(c)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("edges:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, e := range c.edges {
		if strings.Contains(e.Label+e.Source+e.Target, "hunter2") {
			t.Fatal("an environment value reached an edge")
		}
		if e.Target == wQueueRN {
			t.Fatal("an edge still points at the queue ARN instead of its node")
		}
	}
	if c.fnEnv != nil {
		t.Error("environment values are kept after wiring")
	}
	tp := nodeByID(t, c, wTopic)
	if tp.Type != "aws_sns_topic" || tp.Name != "events" || tp.Tags["Owner"] != "team-a" {
		t.Errorf("topic node: %+v", tp)
	}
}

func TestWiringIsQuietWithoutBothEnds(t *testing.T) {
	c := newTestCollector()
	c.add(engine.ResourceNode{ID: wQueue, Name: "orders", Type: "aws_sqs_queue"})
	// one queue and no function: neither lookup may run (nil APIs would panic)
	c.wireWith(context.Background(), wiringAPIs{})
	if len(c.edges) != 0 || len(c.warnings) != 0 {
		t.Fatalf("edges %v warnings %v", c.edges, c.warnings)
	}
}

func TestAmbiguousNameWithoutHintIsNoLink(t *testing.T) {
	c := newTestCollector()
	c.add(engine.ResourceNode{ID: wQueue, Name: "orders", Type: "aws_sqs_queue"})
	c.add(engine.ResourceNode{ID: wTable, Name: "orders", Type: "aws_dynamodb_table"})
	c.add(engine.ResourceNode{ID: wFn, Name: "worker", Type: "aws_lambda_function"})
	c.setEnv(wFn, map[string]string{"TARGET": "orders"})
	c.wireWith(context.Background(), wiringAPIs{esm: fakeESM{}})
	if len(c.edges) != 0 {
		t.Fatalf("guessed: %v", edgeList(c))
	}
}

func TestIncompleteTypesComeFromListingFailures(t *testing.T) {
	got := IncompleteTypes([]string{
		"eu-north-1/sns:topics: the credentials lack SNS:ListTopics",
		"eu-north-1/cloudwatch:sqs: throttled",       // metrics: the queues were still listed
		"global/s3:buckets: access denied",           // a global scanner
		"cost-allocation: Cost Explorer has no data", // not a scanner at all
	}, Scanners())
	want := "eu-north-1/aws_sns_topic global/aws_s3_bucket"
	if strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}

func TestSQSARN(t *testing.T) {
	n := engine.ResourceNode{ID: wQueue, Type: "aws_sqs_queue", Region: "eu-north-1"}
	if got := sqsARN(n); got != wQueueRN {
		t.Errorf("%s", got)
	}
	if sqsARN(engine.ResourceNode{ID: "x", Type: "aws_sqs_queue"}) != "" {
		t.Error("garbage became an ARN")
	}
}
