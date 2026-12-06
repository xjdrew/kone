// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE-GO file.

package dnsconfig

// Config contains the resolver discovery data consumed by KONE. Query search
// expansion, retry timing and address selection belong to the DNS engine.
type Config struct {
	Servers []string
	Search  []string
	UseTCP  bool
	Err     error
}

var defaultNS = []string{"127.0.0.1:53", "[::1]:53"}

func Read() *Config { return dnsReadDefaultConfig() }
