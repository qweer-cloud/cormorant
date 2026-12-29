package jsanalyzer

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

// TestJSDependencyPinningAndIsolation 核实：
// 1. go.mod 将 gotreesitter 精确固定为 v0.59.0，且无任何 replace 指令（兼容第一阶段供应链静态约束）；
// 2. 测试二进制不链接 cgo 版 smacker/go-tree-sitter，也不引入上游 jsluice 模块；
// 3. 本地 JS-only 语法子集（internal/jsgrammar）离线正常解析模板、ASI 等需外部扫描器的语法。
func TestJSDependencyPinningAndIsolation(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	mod := string(b)
	if !strings.Contains(mod, "github.com/odvcencio/gotreesitter v0.59.0") {
		t.Errorf("go.mod 未固定 gotreesitter v0.59.0")
	}
	if strings.Contains(strings.ToLower(mod), "replace ") {
		t.Errorf("go.mod 不应包含 replace 指令")
	}

	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("无法读取测试二进制 BuildInfo")
	}
	for _, dep := range bi.Deps {
		switch dep.Path {
		case "github.com/smacker/go-tree-sitter", "github.com/BishopFox/jsluice", "github.com/praetorian-inc/jsluice":
			t.Errorf("不应链接 cgo tree-sitter 或外部 jsluice 模块: %s@%s", dep.Path, dep.Version)
		}
	}

	// 外部扫描器依赖验证：模板替换 ${...}、正则字面量中的花括号、ASI 自动分号后接请求。
	js := []byte("const re = /\\{a\\}/g;\nconst 前缀 = \"/api\";\nfunction f(x) {\nfetch(`${前缀}/users/${x.id}`) \naxios.get(\"/v2/after-asi\")\n}\n")
	eps := Analyze(js)
	want1 := false
	want2 := false
	for _, ep := range eps {
		if ep.URL == "/api/users/EXPR" {
			want1 = true
		}
		if ep.URL == "/v2/after-asi" {
			want2 = true
		}
	}
	if !want1 || !want2 {
		t.Fatalf("外部扫描器（模板/ASI）解析异常: want1=%v want2=%v eps=%+v", want1, want2, eps)
	}
}
