//go:build race

package engine_test

// raceBuild 标识当前测试二进制启用了 -race 检测器（有约 10–20x 运行开销）。
const raceBuild = true
