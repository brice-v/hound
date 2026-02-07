package config

import "time"

type Config struct {
	Interface           string
	DBPath              string
	FilterPort          int
	FilterHost          string
	FilterSrcHost       string
	FilterDstHost       string
	CaptureRequestBody  bool
	CaptureResponseBody bool
	MaxBodySize         int
	ListenDuration      time.Duration
	LogFile             string
	Verbose             bool
	InspectAllPorts     bool
	Debug               bool
}

func (c *Config) IsDefault() bool {
	return c.Interface == "" &&
		c.FilterPort == 0 &&
		c.FilterHost == "" &&
		c.FilterSrcHost == "" &&
		c.FilterDstHost == ""
}
