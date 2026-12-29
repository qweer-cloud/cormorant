// Package jsgrammar 是 gotreesitter v0.59.0 JavaScript 语法运行时的精简子集。
// 仅包含 JavaScript 语法 blob 及其 external scanner / 运行时 profile，不嵌入其他 205 个语法。
// 来源、修改记录与 MIT 版权声明见根目录 THIRD_PARTY_NOTICES.md。
package jsgrammar

import (
	_ "embed"
	"sync"

	"github.com/odvcencio/gotreesitter"
)

//go:embed javascript.bin
var javascriptBlob []byte

// javascriptBlobSHA256 是内嵌 javascript.bin 的期望哈希，加载时校验，
// 注册表/catalog 替换为其他 blob 时 fail closed 返回 nil。
const javascriptBlobSHA256 = "6706f93890f24d8ea90d6a140df5dde29c02ec8a3213bae16e8cc4df37e33ee0"

var jsLanguageOnce sync.Once
var jsLanguageCached *gotreesitter.Language

// JSLanguage 只加载 JavaScript 语法（含其 external scanner、lex states 与运行时 profile），
// 不导入 grammar_blobs/聚合 grammar 目录，不嵌入其他语法或其许可证内容。
func JSLanguage() *gotreesitter.Language {
	jsLanguageOnce.Do(func() {
		RegisterJavascriptSupport()
		RegisterBlob("javascript", func() []byte { return append([]byte(nil), javascriptBlob...) })
		jsLanguageCached = Language("javascript.bin")
	})
	return jsLanguageCached
}
