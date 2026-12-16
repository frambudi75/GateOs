//go:build linux

package monitor

import (
	"math"
	"syscall"
)

func readRootDiskUsage() (usedGB, totalGB, pct float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil || st.Blocks == 0 {
		return 0, 0, 0
	}
	bsize := uint64(st.Bsize)
	totalBytes := st.Blocks * bsize
	availBytes := st.Bavail * bsize
	usedBytes := uint64(0)
	if totalBytes > availBytes {
		usedBytes = totalBytes - availBytes
	}
	const gb = 1024 * 1024 * 1024
	totalGB = math.Round((float64(totalBytes)/gb)*10) / 10
	usedGB = math.Round((float64(usedBytes)/gb)*10) / 10
	pct = math.Round((float64(usedBytes)*100/float64(totalBytes))*10) / 10
	return usedGB, totalGB, pct
}
