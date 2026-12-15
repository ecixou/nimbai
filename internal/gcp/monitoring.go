package gcp

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"time"
)

// Get reads one JSON answer from a Google API (GET only), for the monitor.
func (c *Client) Get(ctx context.Context, service, path string, q url.Values, out any) error {
	return c.get(ctx, service, path, q, out)
}

// Pages reads a listing page by page.
func (c *Client) Pages(ctx context.Context, service, path string, q url.Values, each func(raw json.RawMessage) error) error {
	return c.pages(ctx, service, path, q, each)
}

// TimeSeries is one metric stream from Cloud Monitoring, newest point first.
type TimeSeries struct {
	Metric   map[string]string // metric labels
	Resource map[string]string // monitored resource labels
	Points   []MetricPoint
}

type MetricPoint struct {
	End   time.Time
	Value float64
}

// Latest is the newest point, if any.
func (t TimeSeries) Latest() (MetricPoint, bool) {
	if len(t.Points) == 0 {
		return MetricPoint{}, false
	}
	return t.Points[0], true
}

// ReadMetric lists a metric over the last window, aligned to step with the
// given aligner (ALIGN_MEAN, ALIGN_MAX, ALIGN_FRACTION_TRUE...). It is a GET
// (projects.timeSeries.list), so it passes the guard.
func (c *Client) ReadMetric(ctx context.Context, project, filter string, window, step time.Duration, aligner string, now time.Time) ([]TimeSeries, error) {
	q := url.Values{
		"filter":                       {filter},
		"interval.startTime":           {now.Add(-window).UTC().Format(time.RFC3339)},
		"interval.endTime":             {now.UTC().Format(time.RFC3339)},
		"aggregation.alignmentPeriod":  {strconv.Itoa(int(step.Seconds())) + "s"},
		"aggregation.perSeriesAligner": {aligner},
		"pageSize":                     {"1000"},
	}
	var out []TimeSeries
	err := c.pages(ctx, "monitoring", "/v3/projects/"+project+"/timeSeries", q, func(raw json.RawMessage) error {
		var p struct {
			Series []struct {
				Metric struct {
					Labels map[string]string `json:"labels"`
				} `json:"metric"`
				Resource struct {
					Labels map[string]string `json:"labels"`
				} `json:"resource"`
				Points []struct {
					Interval struct {
						End time.Time `json:"endTime"`
					} `json:"interval"`
					Value struct {
						Double *float64 `json:"doubleValue"`
						Int64  *string  `json:"int64Value"`
						Bool   *bool    `json:"boolValue"`
					} `json:"value"`
				} `json:"points"`
			} `json:"timeSeries"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		for _, s := range p.Series {
			ts := TimeSeries{Metric: s.Metric.Labels, Resource: s.Resource.Labels}
			for _, pt := range s.Points {
				var v float64
				switch {
				case pt.Value.Double != nil:
					v = *pt.Value.Double
				case pt.Value.Int64 != nil:
					v, _ = strconv.ParseFloat(*pt.Value.Int64, 64)
				case pt.Value.Bool != nil && *pt.Value.Bool:
					v = 1
				}
				ts.Points = append(ts.Points, MetricPoint{End: pt.Interval.End, Value: v})
			}
			sort.Slice(ts.Points, func(i, j int) bool { return ts.Points[i].End.After(ts.Points[j].End) })
			out = append(out, ts)
		}
		return nil
	})
	return out, err
}
