package service

import (
	"testing"

	"cormorant/internal/domain"
)

func TestBaselineExposureSourceKinds(t *testing.T) {
	cases := []struct {
		source, part string
		want         domain.ExposureContext
	}{
		{"app.js", "text", domain.ExposureRepo},
		{"page.html", "script", domain.ExposureRepo},
		{"config.yaml", "text", domain.ExposureConfig},
		{".env", "text", domain.ExposureConfig},
		{"capture.har", "resp.body", domain.ExposurePublicResponse},
		{"notes.txt", "text", domain.ExposureConfig},
	}
	for _, c := range cases {
		if got := baselineExposureFor(c.source, c.part); got != c.want {
			t.Errorf("baselineExposureFor(%q,%q)=%q want %q", c.source, c.part, got, c.want)
		}
	}
}
