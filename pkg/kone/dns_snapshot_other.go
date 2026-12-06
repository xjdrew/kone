//go:build !linux

package kone

import "github.com/xjdrew/kone/pkg/dnsconfig"

func readPlatformDNSConfig() *dnsconfig.Config { return dnsconfig.Read() }

func SystemDNSNeedsAuthorization(DNSConfig) bool { return false }
