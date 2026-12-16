//go:build !linux

package monitor

func readRootDiskUsage() (usedGB, totalGB, pct float64) {
	return 0, 0, 0
}
