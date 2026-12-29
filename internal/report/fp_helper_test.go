package report_test

import (
	"cormorant/internal/engine"
	"cormorant/internal/fingerprint"
	"cormorant/internal/rule"
)

var testFP = func() *fingerprint.Service {
	key := make([]byte, fingerprint.KeySize)
	for i := range key {
		key[i] = byte(i*7 + 1)
	}
	s, err := fingerprint.New(fingerprint.StaticSecret(key))
	if err != nil {
		panic(err)
	}
	return s
}()

func withFP(opt engine.Options) engine.Options {
	opt.Fingerprint = testFP.Compute
	return opt
}

func newTestEngine(rules []*rule.Rule, opt engine.Options) *engine.Engine {
	return engine.New(rules, withFP(opt))
}

func newTestCollector(opt engine.Options) *engine.Collector {
	return engine.NewCollector(withFP(opt))
}
