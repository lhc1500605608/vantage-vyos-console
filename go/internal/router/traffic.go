package router

import (
	"math"
	"time"

	"vantage/internal/changes"
)

func noise(seed float64) float64 {
	x := math.Sin(seed*12.9898+78.233) * 43758.5453
	return x - math.Floor(x)
}

func roundTo(value float64, decimals int) float64 {
	factor := math.Pow(10, float64(decimals))
	return math.Round(value*factor) / factor
}

// TrafficAt returns deterministic, time-of-day aware synthetic throughput in
// Mbps for a timestamp. It mirrors server/demo/traffic.ts.
func TrafficAt(ts int64) (down, up float64) {
	date := time.UnixMilli(ts).Local()
	hour := float64(date.Hour()) + float64(date.Minute())/60 + float64(date.Second())/3600
	dayCurve := 0.5 + 0.5*math.Sin(((hour-9)/24)*math.Pi*2)
	eveningBump := 0.22 * math.Exp(-math.Pow((hour-21)/2.4, 2))
	lunchBump := 0.08 * math.Exp(-math.Pow((hour-12.5)/1.5, 2))
	slow := 0.06 * math.Sin(float64(ts)/130000)
	fast := 0.025 * math.Sin(float64(ts)/17000+1.3)
	jitter := (noise(math.Floor(float64(ts)/4000)) - 0.5) * 0.035
	down = math.Max(38, 168+470*dayCurve+160*eveningBump+55*lunchBump+70*slow+30*fast+jitter*420)
	up = math.Max(14, down*0.148+18+13*math.Sin(hour*0.8+0.4)+8*slow+5*fast)
	return roundTo(down, 1), roundTo(up, 1)
}

// BuildTrafficSeries samples TrafficAt across the selected window.
func BuildTrafficSeries(rangeStr string, now int64) []changes.TrafficPoint {
	span := int64(86_400_000)
	steps := 48
	if rangeStr == "1h" {
		span = 3_600_000
		steps = 30
	}
	series := make([]changes.TrafficPoint, 0, steps+1)
	for i := 0; i <= steps; i++ {
		t := float64(now-span) + float64(span)*float64(i)/float64(steps)
		down, up := TrafficAt(int64(t))
		series = append(series, changes.TrafficPoint{T: int64(math.Round(t)), Down: down, Up: up})
	}
	return series
}
