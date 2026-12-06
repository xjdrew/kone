// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE-GO file.

//go:build !windows

// Read system DNS config from /etc/resolv.conf

package dnsconfig

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"strings"
)

var DefaultResolvFile = "/etc/resolv.conf"
var getHostname = os.Hostname

func dnsReadDefaultConfig() *Config { return dnsReadConfig(DefaultResolvFile) }

// Resolver discovery reads the system file only. The engine implements DNS
// queries itself, so libc retry/search-order options are not configuration.
func dnsReadConfig(filename string) *Config {
	conf := &Config{}
	file, err := os.Open(filename)
	if err != nil {
		conf.Servers, conf.Search, conf.Err = append([]string(nil), defaultNS...), dnsDefaultSearch(), err
		return conf
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			if address, err := netip.ParseAddr(fields[1]); err == nil && len(conf.Servers) < 3 {
				conf.Servers = append(conf.Servers, net.JoinHostPort(address.String(), "53"))
			}
		case "domain":
			conf.Search = []string{ensureRooted(fields[1])}
		case "search":
			conf.Search = nil
			for _, name := range fields[1:] {
				if name != "." {
					conf.Search = append(conf.Search, ensureRooted(name))
				}
			}
		case "options":
			for _, option := range fields[1:] {
				if option == "use-vc" || option == "usevc" || option == "tcp" {
					conf.UseTCP = true
				}
			}
		}
	}
	conf.Err = scanner.Err()
	if len(conf.Servers) == 0 {
		conf.Servers = append([]string(nil), defaultNS...)
	}
	if len(conf.Search) == 0 {
		conf.Search = dnsDefaultSearch()
	}
	return conf
}

func dnsDefaultSearch() []string {
	hostname, err := getHostname()
	if err != nil {
		return nil
	}
	if index := strings.IndexByte(hostname, '.'); index >= 0 && index < len(hostname)-1 {
		return []string{ensureRooted(hostname[index+1:])}
	}
	return nil
}

func ensureRooted(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}
