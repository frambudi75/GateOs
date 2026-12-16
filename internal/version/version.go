package version

// Build-time metadata, overridden via -ldflags when building releases.
var (
	Version   = "0.5.0"
	Commit    = "dev"
	BuildDate = "unknown"
	Repo      = "frambudi75/GateOs"
)
