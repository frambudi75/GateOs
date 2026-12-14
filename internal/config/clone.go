package config

import "encoding/json"

// Clone returns a deep copy, including nested slices (peers, ports, static hosts).
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		panic(err) // Config holds only JSON-safe types
	}
	var out Config
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return &out
}
