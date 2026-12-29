package rule

import (
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// TestExtendStackLinesIndexDifferential 逐位置差分：stackLineIndex.extendEnd 与
// 兼容路径 extendStackLines 在所有行边界与任意偏移位置必须返回完全一致的结束位置。
func TestExtendStackLinesIndexDifferential(t *testing.T) {
	continuations := []string{
		"at com.example.Foo.bar(Foo.java:12)",
		"\tat com.example.Foo.bar(Foo.java:12)",
		"    at async Object.run (app.js:1:2)",
		`  File "x.py", line 3, in f`,
		"Caused by: java.lang.IllegalStateException: x",
		"\tSuppressed: java.lang.Exception",
		"... 3 more",
		"created by org.example.Worker.run(Worker.java:5)",
		"goroutine 1 [running]:",
		"panic(runtime error)",
		"java.lang.RuntimeException: boom",
		"javax.net.ssl.SSLException",
		"org.springframework.Foo",
		"com.example.Bar",
		"jakarta.servlet.ServletException",
		"System.OutOfMemoryException",
	}
	others := []string{
		"hello world",
		"password: S3cr3t!",
		"{\"a\":1}",
		"",
		"   ",
		"12345",
		"stack trace follows",
		"手机 13800138000",
	}
	all := append(append([]string{}, continuations...), others...)
	rng := rand.New(rand.NewSource(20241223))
	for tc := 0; tc < 4000; tc++ {
		n := rng.Intn(10) + 1
		sep := "\n"
		if rng.Intn(3) == 0 {
			sep = "\r\n"
		}
		lines := make([]string, n)
		for i := range lines {
			lines[i] = all[rng.Intn(len(all))]
		}
		text := strings.Join(lines, sep)
		if rng.Intn(2) == 0 {
			text += sep
		}
		li := buildStackLineIndex(text)
		// 覆盖每行起止位置及若干随机偏移。
		positions := []int{0, len(text)}
		for _, s := range li.starts {
			positions = append(positions, s)
		}
		for _, e := range li.ends {
			positions = append(positions, e)
		}
		for i := 0; i < 4; i++ {
			positions = append(positions, rng.Intn(len(text)+1))
		}
		for _, pos := range positions {
			got := li.extendEnd(pos)
			want := extendStackLines(text, pos)
			if got != want {
				t.Fatalf("extend 差分不一致 tc=%d pos=%d got=%d want=%d text=%q", tc, pos, got, want, text)
			}
		}
	}
}

// TestValidateStackDifferential 批量校验路径（validateStackAll / 索引）与兼容路径
// （validateStack / extendStackLines）在 6000 组确定性随机堆栈文本上逐字段一致：
// Start/End/Normalized/Confidence/Preview/Meta 全部相同（规则语义不变）。
func TestValidateStackDifferential(t *testing.T) {
	triggers := []string{
		"java.lang.RuntimeException: boom",
		"Traceback (most recent call last):",
		`File "app.py", line 12, in main`,
		"at com.example.Foo.bar(Foo.java:12)",
		"\tat com.example.Foo.bar(Foo.java:12)",
		"goroutine 7 [running]:",
		"panic: runtime error",
		"java.lang.NullPointerException",
	}
	continuations := []string{
		"at com.example.Foo.bar(Foo.java:12)",
		"\tat com.example.Foo.bar(Foo.java:12)",
		"   at async run (x.js:1:2)",
		`  File "x.py", line 3, in f`,
		"Caused by: java.lang.Exception: x",
		"Suppressed: org.example.Thing",
		"... 2 more",
		"created by com.example.Main.main(Main.java:1)",
		"java.lang.IllegalStateException: bad",
	}
	others := []string{
		"normal text line",
		"password: Tr0ub4dor&3",
		"{\"k\":\"v\"}",
		"",
		"  ",
		"mobile 13800138000",
		"error here", // 含关键词但不是延续行
	}
	all := append(append(append([]string{}, triggers...), continuations...), others...)
	rng := rand.New(rand.NewSource(0x51AC7E57))
	for tc := 0; tc < 6000; tc++ {
		n := rng.Intn(12) + 1
		sep := "\n"
		if rng.Intn(4) == 0 {
			sep = "\r\n"
		}
		lines := make([]string, n)
		for i := range lines {
			if rng.Intn(3) == 0 {
				lines[i] = triggers[rng.Intn(len(triggers))]
			} else {
				lines[i] = all[rng.Intn(len(all))]
			}
		}
		text := strings.Join(lines, sep)
		if rng.Intn(2) == 0 {
			text += sep
		}
		idxs := stackRe.FindAllStringSubmatchIndex(text, -1)
		var want []*Match
		for _, idx := range idxs {
			if len(idx) < 2 {
				continue
			}
			if m := validateStack(text, idx); m != nil {
				want = append(want, m)
			}
		}
		got := validateStackAll(text, idxs)
		if len(got) != len(want) {
			t.Fatalf("批量与兼容路径结果数不同 tc=%d got=%d want=%d text=%q", tc, len(got), len(want), text)
		}
		for i := range got {
			if !reflect.DeepEqual(got[i], want[i]) {
				t.Fatalf("堆栈校验差分不一致 tc=%d idx=%d\ngot =%s\nwant=%s\ntext=%q",
					tc, i, dumpMatch(got[i]), dumpMatch(want[i]), text)
			}
		}
		// 索引逐条校验与批量结果一致。
		if len(idxs) > 0 {
			li := buildStackLineIndex(text)
			for i, idx := range idxs {
				if len(idx) < 2 {
					continue
				}
				im := validateStackIndexed(text, li, idx[0], idx[1])
				var wm *Match
				if i < len(idxs) {
					wm = validateStack(text, idx)
				}
				if !reflect.DeepEqual(im, wm) {
					t.Fatalf("索引校验差分不一致 tc=%d idx=%d\ngot =%s\nwant=%s\ntext=%q",
						tc, i, dumpMatch(im), dumpMatch(wm), text)
				}
			}
		}
	}
}

func dumpMatch(m *Match) string {
	if m == nil {
		return "<nil>"
	}
	return "start=" + strconv.Itoa(m.Start) + " end=" + strconv.Itoa(m.End) +
		" norm=" + strconv.Quote(m.Normalized) + " conf=" + strconv.Itoa(m.Confidence) +
		" preview=" + strconv.Quote(m.Preview) + " meta=" + strconv.Quote(strings.Join([]string{m.Meta["kind"], m.Meta["lines"]}, ","))
}
