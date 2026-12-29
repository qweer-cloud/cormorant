package app_test

import (
	"context"
	"cormorant/internal/app"
	"strings"
	"testing"
)

func TestURLSecretsRawFirstPersistAndRender(t *testing.T) {
	rt, _ := openRuntime(t)
	ctx := context.Background()
	rawURLs := []string{
		"https://user:Passw0rd99@example.com/api?token=SecretTok123&api_key=KeySecret456#fragSecret",
		"mysql://root:DbRootPass@127.0.0.1:3306/appdb",
		"https://bucket.s3.amazonaws.com/a.png?X-Amz-Signature=SigSecretABC&X-Amz-Credential=CredABC",
	}
	text := strings.Join(rawURLs, "\n")
	res, err := rt.RunScan(ctx, app.ScanRequest{Name: "url-raw", Texts: []app.TextInput{{Path: "<text>", Text: text}}})
	if err != nil {
		t.Fatal(err)
	}
	evs, err := rt.Service().ListEvidence(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	joinedCtx := ""
	for _, e := range evs {
		joinedCtx += e.Context + "\n"
	}
	hist, err := rt.TaskReport(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	hctx := ""
	for _, f := range hist.Findings {
		for _, l := range f.Locations {
			hctx += l.Context + " " + l.ReqURL + "\n"
		}
	}
	outs := renderRawAllReports(t, hist)
	for _, s := range []string{"Passw0rd99", "SecretTok123", "KeySecret456", "fragSecret", "DbRootPass", "SigSecretABC", "CredABC"} {
		if !strings.Contains(joinedCtx, s) || !strings.Contains(hctx, s) ||
			!strings.Contains(outs["json"], s) || !strings.Contains(outs["html"], s) {
			t.Errorf("原始 URL 秘密 %q 在 Evidence/TaskReport/JSON/HTML 中未完整保留", s)
		}
	}
}
