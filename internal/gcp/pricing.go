package gcp

import "strings"

// List prices, us-central1, USD per month (730 h), on-demand, without
// sustained-use or committed-use discounts. Other regions cost up to ~20%
// more; these are estimates for ranking, not a bill.
var machinePrices = map[string]float64{
	"e2-micro": 6.11, "e2-small": 12.23, "e2-medium": 24.46,
	"e2-standard-2": 48.91, "e2-standard-4": 97.83, "e2-standard-8": 195.66,
	"e2-highmem-2": 65.99, "e2-highcpu-2": 36.08,
	"n1-standard-1": 34.67, "n1-standard-2": 69.35, "n1-standard-4": 138.70,
	"n2-standard-2": 70.90, "n2-standard-4": 141.80, "n2d-standard-2": 61.68,
	"t2d-standard-1": 30.88, "c3-standard-4": 152.75,
	"f1-micro": 5.55, "g1-small": 19.35,
}

// machineMonthly is the price of a machine type; unknown types get a flat
// guess from the vCPU count in the name.
func machineMonthly(mt string) (float64, bool) {
	if p, ok := machinePrices[mt]; ok {
		return p, true
	}
	if i := strings.LastIndex(mt, "-"); i >= 0 {
		var cpu float64
		for _, ch := range mt[i+1:] {
			if ch < '0' || ch > '9' {
				cpu = 0
				break
			}
			cpu = cpu*10 + float64(ch-'0')
		}
		if cpu > 0 {
			return 25 * cpu, false
		}
	}
	return 25, false
}

// diskMonthly is the price of a persistent disk per month.
func diskMonthly(typ string, gb int) float64 {
	per := map[string]float64{
		"pd-standard": 0.04, "pd-balanced": 0.10, "pd-ssd": 0.17, "pd-extreme": 0.125,
		"hyperdisk-balanced": 0.08,
	}[typ]
	if per == 0 {
		per = 0.10
	}
	return per * float64(gb)
}

// externalIPMonthly is a static external IPv4 address, in use or not.
const externalIPMonthly = 7.30
