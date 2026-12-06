// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE-GO file.

//go:build !windows

package dnsconfig

import (
	"errors"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolverDiscoveryReadsOnlyEngineInputs(t *testing.T) {
	original := getHostname
	t.Cleanup(func() { getHostname = original })
	getHostname = func() (string, error) { return "host.domain.local", nil }
	for _, item := range []struct {
		name            string
		servers, search []string
		tcp             bool
	}{
		{"resolv.conf", []string{"8.8.8.8:53", "[2001:4860:4860::8888]:53", "[fe80::1%lo0]:53"}, []string{"localdomain."}, false},
		{"domain-resolv.conf", []string{"8.8.8.8:53"}, []string{"localdomain."}, false},
		{"search-resolv.conf", []string{"8.8.8.8:53"}, []string{"test.", "invalid."}, false},
		{"search-single-dot-resolv.conf", []string{"8.8.8.8:53"}, []string{"domain.local."}, false},
		{"empty-resolv.conf", defaultNS, []string{"domain.local."}, false},
		{"linux-use-vc-resolv.conf", defaultNS, []string{"domain.local."}, true},
		{"freebsd-usevc-resolv.conf", defaultNS, []string{"domain.local."}, true},
		{"openbsd-tcp-resolv.conf", defaultNS, []string{"domain.local."}, true},
	} {
		t.Run(item.name, func(t *testing.T) {
			got := dnsReadConfig(filepath.Join("testdata", item.name))
			require.NoError(t, got.Err)
			require.Equal(t, item.servers, got.Servers)
			require.Equal(t, item.search, got.Search)
			require.Equal(t, item.tcp, got.UseTCP)
		})
	}
	missing := dnsReadConfig(filepath.Join(t.TempDir(), "missing"))
	require.ErrorIs(t, missing.Err, os.ErrNotExist)
	require.Equal(t, defaultNS, missing.Servers)
	require.Equal(t, []string{"domain.local."}, missing.Search)
	for _, hostname := range []string{"host", "host."} {
		getHostname = func() (string, error) { return hostname, nil }
		require.Empty(t, dnsDefaultSearch())
	}
	getHostname = func() (string, error) { return "", errors.New("hostname unavailable") }
	require.Empty(t, dnsDefaultSearch())
}

func TestResolverFileReadErrorsAreVisibleAndDefaultsAreIndependentlyOwned(t *testing.T) {
	file := filepath.Join(t.TempDir(), "resolv.conf")
	require.NoError(t, os.WriteFile(file, []byte(strings.Repeat("x", 65537)), 0600))
	require.Error(t, dnsReadConfig(file).Err, "an overlong line cannot silently hide later system resolver data")
	require.Error(t, dnsReadConfig(t.TempDir()).Err)
	a, b := dnsReadConfig(file+".missing"), dnsReadConfig(file+".missing")
	a.Servers[0] = "caller mutation"
	require.Equal(t, "127.0.0.1:53", b.Servers[0])
}
