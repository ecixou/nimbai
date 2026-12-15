package aws

import (
	"context"
	"fmt"

	"nimbai/internal/engine"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snsTypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
)

// SNS topics are glue: they cost little, but a map without them shows a
// queue that nothing writes to. Subscriptions become edges to the queues and
// functions they deliver to (resolved to nodes by wire()).

type snsAPI interface {
	sns.ListTopicsAPIClient
	sns.ListSubscriptionsAPIClient
	ListTagsForResource(ctx context.Context, in *sns.ListTagsForResourceInput, opts ...func(*sns.Options)) (*sns.ListTagsForResourceOutput, error)
}

func scanSNS(ctx context.Context, cfg aws.Config, c *collector) {
	scanSNSWith(ctx, sns.NewFromConfig(cfg), cloudwatch.NewFromConfig(cfg), c)
}

// snsPublishPerMillion is the price of a million publishes (first million a
// month free, which the estimate ignores).
const snsPublishPerMillion = 0.50

func scanSNSWith(ctx context.Context, api snsAPI, cw metricDataAPI, c *collector) {
	var arns []string
	p := sns.NewListTopicsPaginator(api, &sns.ListTopicsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			c.warn("sns:topics", err)
			return
		}
		for _, t := range page.Topics {
			arns = append(arns, aws.ToString(t.TopicArn))
		}
	}
	if len(arns) == 0 {
		return
	}
	days := c.th.IdleWindowDays
	var qs []mq
	for _, a := range arns {
		qs = append(qs, mq{"p/" + lastToken(a), "AWS/SNS", "NumberOfMessagesPublished", map[string]string{"TopicName": lastToken(a)}, "Sum"})
	}
	m, merr := batchMetrics(ctx, cw, qs, days)
	if merr != nil {
		c.warn("cloudwatch:sns", merr)
	}
	for _, a := range arns {
		name := lastToken(a)
		var tags map[string]string
		if t, err := api.ListTagsForResource(ctx, &sns.ListTagsForResourceInput{ResourceArn: aws.String(a)}); err == nil {
			tags = tagMap(t.Tags, func(x snsTypes.Tag) (string, string) { return aws.ToString(x.Key), aws.ToString(x.Value) })
		}
		n := engine.ResourceNode{
			ID: a, Name: name, Type: "aws_sns_topic", Group: parseGroup(name), Tags: tags,
			CostSource: engine.CostEstimated, Attrs: map[string]string{}, Drivers: map[string]float64{},
		}
		applyManagement(&n)
		if merr == nil {
			pub := m["p/"+name].Value * 30 / float64(days)
			n.MonthlyCost = pub / 1e6 * snsPublishPerMillion
			n.Drivers["publishes"] = pub
			n.Attrs["published_30d"] = fmt.Sprintf("%.0f", pub)
		} else {
			n.CostSource = engine.CostNotAvailable
		}
		n.Evidence = append(n.Evidence, "publish charges only; deliveries to e-mail, SMS and HTTP endpoints are billed separately and not included")
		c.add(n)
	}

	sp := sns.NewListSubscriptionsPaginator(api, &sns.ListSubscriptionsInput{})
	for sp.HasMorePages() {
		page, err := sp.NextPage(ctx)
		if err != nil {
			c.warn("sns:subscriptions", err)
			return
		}
		for _, s := range page.Subscriptions {
			switch aws.ToString(s.Protocol) {
			case "sqs", "lambda", "firehose":
				c.link(aws.ToString(s.TopicArn), aws.ToString(s.Endpoint), "delivers to")
			}
		}
	}
}

func init() {
	register(Scanner{
		Name: "sns", Desc: "SNS topics and what they deliver to",
		Types:    map[string]string{"aws_sns_topic": "Amazon Simple Notification Service"},
		Regional: scanSNS,
	})
}
