package group

// NO MERGEAR. Probe for the crypto-portability CI job: this file imports os on
// purpose, and the job must fail on it.

import "os"

// probeHostname touches the filesystem/host, which crypto/ must never do.
func probeHostname() string {
	h, _ := os.Hostname()
	return h
}

var _ = probeHostname
