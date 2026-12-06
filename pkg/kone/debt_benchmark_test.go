package kone

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/xjdrew/kone/pkg/connectionhealth"
)

func BenchmarkConfigClone(b *testing.B) {
	cfg := DefaultConfig()
	cfg.Policy.Smart.Candidates = []string{"office", "home"}
	for index := range 64 {
		cfg.Rule = append(cfg.Rule, RuleConfig{ID: fmt.Sprint(index), Schema: "DOMAIN", Pattern: "example.com", Outbound: BuiltinDirect, Ports: []uint16{80, 443}})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		runtime.KeepAlive(cfg.Clone())
	}
}
func BenchmarkHealthRecord(b *testing.B) {
	for _, size := range []int{64, 2000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			ledger, err := connectionhealth.Open("")
			if err != nil {
				b.Fatal(err)
			}
			now := time.Now()
			domains := make([]string, size)
			for index := range size {
				domains[index] = fmt.Sprintf("target-%d.example", index)
				_, err := ledger.Record(domains[index], "", "failed", connectionhealth.Result{Protocol: "tcp", Port: 443, Source: "business", Status: "failed", Time: now}, "observed")
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for index := range b.N {
				_, err := ledger.Record(domains[index%size], "", "failed", connectionhealth.Result{Protocol: "tcp", Port: 443, Source: "business", Status: "failed", Time: now}, "observed")
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
