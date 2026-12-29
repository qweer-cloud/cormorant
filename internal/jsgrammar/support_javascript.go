
package jsgrammar

// RegisterJavascriptSupport registers the scanner support for javascript.
func RegisterJavascriptSupport() {
	RegisterExternalScanner("javascript", JavaScriptExternalScanner{})
}
