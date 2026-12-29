//go:build windows

package gui

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// 无边框窗口：去掉系统标题栏（WS_CAPTION），标题栏由 HTML 自绘，
// 与深色界面一体。保留 WS_THICKFRAME/WS_SYSMENU/最小化/最大化样式，
// 系统的贴边、Win+方向键、Alt+Space 菜单仍可用；拖动、双击最大化、
// 边缘缩放由 HTML 标题栏与缩放条经绑定转发 WM_NCLBUTTONDOWN 实现
// （WebView2 子窗口盖满客户区，父窗口收不到标题栏区域的鼠标消息）。
//
// unsafe 仅用于 WM_NCCALCSIZE 参数结构体指针转换，与 dialog.go 同类。

const (
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsThickFrame  = 0x00040000
	wsMinimizeBox = 0x00020000
	wsMaximizeBox = 0x00010000

	gwlStyle    = ^uintptr(15) // GWL_STYLE = -16
	gwlpWndProc = ^uintptr(3)  // GWLP_WNDPROC = -4

	wmNCCalcSize   = 0x0083
	wmNCLButtonDn  = 0x00A1
	wmClose        = 0x0010
	htCaption      = 2
	htLeft         = 10
	htRight        = 11
	htTop          = 12
	htTopLeft      = 13
	htTopRight     = 14
	htBottom       = 15
	htBottomLeft   = 16
	htBottomRight  = 17
	swMinimize     = 6
	swMaximize     = 3
	swRestore      = 9
	swpNoSize      = 0x0001
	swpNoMove      = 0x0002
	swpNoZOrder    = 0x0004
	swpNoActivate  = 0x0010
	swpFrameChange = 0x0020
	smCXFrame      = 32
	smCYFrame      = 33
	smCXPadded     = 92

	// DWMWA_WINDOW_CORNER_PREFERENCE / DWMWCP_ROUND（Windows 11 圆角）
	dwmCornerPref  = 33
	dwmCornerRound = 2
)

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	dwmapi               = windows.NewLazySystemDLL("dwmapi.dll")
	procGetWindowLongPtr = user32.NewProc("GetWindowLongPtrW")
	procSetWindowLongPtr = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProc   = user32.NewProc("CallWindowProcW")
	procSetWindowPos     = user32.NewProc("SetWindowPos")
	procShowWindow       = user32.NewProc("ShowWindow")
	procIsZoomed         = user32.NewProc("IsZoomed")
	procReleaseCapture   = user32.NewProc("ReleaseCapture")
	procSendMessage      = user32.NewProc("SendMessageW")
	procPostMessage      = user32.NewProc("PostMessageW")
	procGetSystemMetrics = user32.NewProc("GetSystemMetrics")
	procGetCursorPos     = user32.NewProc("GetCursorPos")

	origWndProc  uintptr
	frameWndProc = windows.NewCallback(frameProc)
)

type winRect struct{ Left, Top, Right, Bottom int32 }

type ncCalcSizeParams struct {
	Rgrc      [3]winRect
	WindowPos uintptr
}

// frameProc 子类化窗口过程：只接管 WM_NCCALCSIZE 让客户区铺满窗口
// （无标题栏无边框），其余消息原样转给 go-webview2 的窗口过程。
func frameProc(hwnd, msg, wp, lp uintptr) uintptr {
	if msg == wmNCCalcSize && wp != 0 {
		// 最大化时窗口矩形会超出屏幕一个边框宽，客户区内缩回来，
		// 否则内容被屏幕边缘裁掉、任务栏被盖住。
		if r, _, _ := procIsZoomed.Call(hwnd); r != 0 {
			// lp 是系统传入的 NCCALCSIZE_PARAMS 指针。
			var p *ncCalcSizeParams
			*(*uintptr)(unsafe.Pointer(&p)) = lp
			fx, _, _ := procGetSystemMetrics.Call(smCXFrame)
			fy, _, _ := procGetSystemMetrics.Call(smCYFrame)
			pad, _, _ := procGetSystemMetrics.Call(smCXPadded)
			p.Rgrc[0].Left += int32(fx + pad)
			p.Rgrc[0].Right -= int32(fx + pad)
			p.Rgrc[0].Top += int32(fy + pad)
			p.Rgrc[0].Bottom -= int32(fy + pad)
		}
		return 0
	}
	r, _, _ := procCallWindowProc.Call(origWndProc, hwnd, msg, wp, lp)
	return r
}

// makeFrameless 把 go-webview2 创建的普通窗口改成无边框：
// 去 WS_CAPTION、子类化窗口过程、DWM 顶边延伸保留阴影、Win11 圆角。
func makeFrameless(hwnd uintptr) {
	style, _, _ := procGetWindowLongPtr.Call(hwnd, gwlStyle)
	style = (style &^ wsCaption) | wsThickFrame | wsSysMenu | wsMinimizeBox | wsMaximizeBox
	procSetWindowLongPtr.Call(hwnd, gwlStyle, style)
	origWndProc, _, _ = procSetWindowLongPtr.Call(hwnd, gwlpWndProc, frameWndProc)
	procSetWindowPos.Call(hwnd, 0, 0, 0, 0, 0,
		swpNoMove|swpNoSize|swpNoZOrder|swpNoActivate|swpFrameChange)
	// DWM 延伸 1px 顶边：无边框窗口也保留系统阴影。
	type margins struct{ Left, Right, Top, Bottom int32 }
	m := margins{Top: 1}
	_, _, _ = dwmapi.NewProc("DwmExtendFrameIntoClientArea").Call(
		hwnd, uintptr(unsafe.Pointer(&m)))
	pref := int32(dwmCornerRound)
	_, _, _ = dwmapi.NewProc("DwmSetWindowAttribute").Call(
		hwnd, dwmCornerPref, uintptr(unsafe.Pointer(&pref)), 4)
}

func winIsMax(hwnd uintptr) bool {
	r, _, _ := procIsZoomed.Call(hwnd)
	return r != 0
}

// winControl 执行自绘标题栏按钮：min / max（最大化与还原切换）/ close。
func winControl(hwnd uintptr, action string) {
	switch action {
	case "min":
		procShowWindow.Call(hwnd, swMinimize)
	case "max":
		if winIsMax(hwnd) {
			procShowWindow.Call(hwnd, swRestore)
		} else {
			procShowWindow.Call(hwnd, swMaximize)
		}
	case "close":
		procPostMessage.Call(hwnd, wmClose, 0, 0)
	}
}

// winDrag 开始拖动窗口：把 HTML 标题栏的按下转发成系统标题栏拖动，
// 贴边吸附、拖到顶部最大化都由系统处理。
func winDrag(hwnd uintptr) {
	var pt struct{ X, Y int32 }
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procReleaseCapture.Call()
	procSendMessage.Call(hwnd, wmNCLButtonDn, htCaption,
		uintptr(uint32(pt.X))|uintptr(uint32(pt.Y))<<32)
}

// winResize 开始边缘缩放：dir 为 n/s/w/e/nw/ne/sw/se。
func winResize(hwnd uintptr, dir string) {
	ht := map[string]uintptr{
		"w": htLeft, "e": htRight, "n": htTop, "nw": htTopLeft,
		"ne": htTopRight, "s": htBottom, "sw": htBottomLeft, "se": htBottomRight,
	}[dir]
	if ht == 0 || winIsMax(hwnd) {
		return
	}
	var pt struct{ X, Y int32 }
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procReleaseCapture.Call()
	procSendMessage.Call(hwnd, wmNCLButtonDn, ht,
		uintptr(uint32(pt.X))|uintptr(uint32(pt.Y))<<32)
}
