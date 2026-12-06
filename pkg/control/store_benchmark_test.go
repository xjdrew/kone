package control

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/xjdrew/kone/pkg/kone"
)

// Copy an already valid editing document; this is not a config parsing benchmark.
func BenchmarkDocumentClone(b *testing.B) {
	cfg := kone.DefaultConfig()
	for index := range 64 {
		cfg.Rule = append(cfg.Rule, kone.RuleConfig{ID: fmt.Sprint(index), Schema: "DOMAIN", Pattern: "example.com", Outbound: kone.BuiltinDirect, Ports: []uint16{80, 443}})
	}
	document := Document{Version: 1, Config: cfg, Inbound: Inbound{ID: "tun-main", Name: "TUN"}}
	if copied := cloneDocument(document); copied.Config == nil || len(copied.Config.Rule) != 64 {
		b.Fatal("document copy lost configuration")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		runtime.KeepAlive(cloneDocument(document))
	}
}
