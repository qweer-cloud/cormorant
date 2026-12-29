package jsgrammar

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// A-M26: 环境变量不得替换内嵌语法；未知语言加载返回 nil 而非 panic。
func TestHardenedGrammarEnvOverrideIgnored(t *testing.T) {
	dir := t.TempDir()
	// 放一个损坏的 javascript.bin，旧实现会尝试用它替换内嵌语法。
	if err := os.WriteFile(filepath.Join(dir, "javascript.bin"), []byte("not a grammar"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOTREESITTER_GRAMMARGEN_BLOB_DIR", dir)
	if lang := JSLanguage(); lang == nil {
		t.Fatal("环境变量指向损坏 blob 时仍应加载内嵌 JavaScript 语法")
	}
	if lang := Language("javascript"); lang == nil {
		t.Fatal("Language(javascript) 不应为 nil")
	}
}

func TestHardenedGrammarUnknownLanguageNoPanic(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("未知语言加载不应 panic: %v", r)
		}
	}()
	if lang := Language("definitely-not-a-language-xyz"); lang != nil {
		t.Errorf("未知语言应返回 nil，实际 %v", lang)
	}
	if lang := Language("../../etc/passwd"); lang != nil {
		t.Errorf("路径穿越式语言名应返回 nil，实际 %v", lang)
	}
}

// A-M26: 注册表并发读写竞态安全（-race 验证）。
func TestHardenedGrammarRegistryConcurrent(t *testing.T) {
	origReserved, hadReserved := LookupReservedWords("javascript")
	defer func() {
		if hadReserved {
			RegisterReservedWords("javascript", origReserved)
		}
	}()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				RegisterExternalScanner("javascript", JavaScriptExternalScanner{})
				_ = LookupExternalScanner("javascript")
				RegisterExternalLexStates("javascript", javascriptExternalLexStates)
				_ = LookupExternalLexStates("javascript")
				RegisterReservedWords("javascript", ReservedWordTable{})
				_, _ = LookupReservedWords("javascript")
				_ = JSLanguage()
			}
		}()
	}
	wg.Wait()
}
