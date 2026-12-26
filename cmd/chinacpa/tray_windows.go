//go:build windows

package main

import (
	"context"
	"embed"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"chinacpa/internal/scheduler"
	"golang.org/x/sys/windows"
)

//go:embed tray.ico
var trayIconFS embed.FS

const (
	wmUser        = 0x0400
	wmTrayCallback = wmUser + 1
	wmQuitApp     = wmUser + 2
	wmShowMenu    = wmUser + 3
	menuOpenPanel = 1001
	menuOpenLog   = 1002
	menuExit      = 1003

	nimAdd    = 0x00000000
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	wmRButtonUp  = 0x0205
	wmLButtonUp  = 0x0202
	tpmReturnCmd = 0x0100
	mfSeparator  = 0x00000800
)

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	shell32 = windows.NewLazySystemDLL("shell32.dll")

	pRegisterClassExW         = user32.NewProc("RegisterClassExW")
	pCreateWindowExW          = user32.NewProc("CreateWindowExW")
	pDefWindowProcW           = user32.NewProc("DefWindowProcW")
	pGetMessageW              = user32.NewProc("GetMessageW")
	pTranslateMessage         = user32.NewProc("TranslateMessage")
	pDispatchMessageW         = user32.NewProc("DispatchMessageW")
	pPostQuitMessage          = user32.NewProc("PostQuitMessage")
	pPostMessageW             = user32.NewProc("PostMessageW")
	pSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	pGetCursorPos             = user32.NewProc("GetCursorPos")
	pCreatePopupMenu          = user32.NewProc("CreatePopupMenu")
	pDestroyMenu              = user32.NewProc("DestroyMenu")
	pAppendMenuW              = user32.NewProc("AppendMenuW")
	pTrackPopupMenu           = user32.NewProc("TrackPopupMenu")
	pCreateIconFromResourceEx = user32.NewProc("CreateIconFromResourceEx")
	pDestroyIcon              = user32.NewProc("DestroyIcon")
	pShellNotifyIconW         = shell32.NewProc("Shell_NotifyIconW")
)

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type notifyIconDataW struct {
	Size               uint32
	Wnd                windows.Handle
	ID                 uint32
	Flags              uint32
	CallbackMessage    uint32
	Icon               windows.Handle
	Tip                [128]uint16
	State              uint32
	StateMask          uint32
	Info               [256]uint16
	Timeout            uint32
	VersionOrInfoFlags uint32
	GUID               windows.GUID
}

type point struct {
	X int32
	Y int32
}

type winMsg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

func utf16Ptr(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return nil
	}
	return p
}

// runWindows 在 Windows 下默认无控制台+托盘模式；CCPA_CONSOLE=1 时回退到传统控制台模式。
func runWindows(srv *http.Server, sched *scheduler.Scheduler, dataDir, panelURL string, accountCount int) {
	if os.Getenv("CCPA_CONSOLE") == "1" {
		log.Printf("ChinaCPA 启动: 面板 %s 接口 %sv1 账号 %d 个", panelURL, panelURL, accountCount)
		runConsole(srv)
		return
	}
	logPath := setupNoConsoleLog(dataDir)
	log.Printf("ChinaCPA 启动: 面板 %s 接口 %sv1 账号 %d 个", panelURL, panelURL, accountCount)
	serveAndWait(srv, sched, panelURL, logPath)
}

// runConsole 控制台模式：保持标准日志输出，等待 HTTP 服务结束。
func runConsole(srv *http.Server) {
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("HTTP 服务退出: %v", err)
	}
}
// setupNoConsoleLog 托盘模式下把日志重定向到 data/chinacpa.log。
func setupNoConsoleLog(dataDir string) string {
	logPath := filepath.Join(dataDir, "chinacpa.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return logPath
	}
	log.SetFlags(log.LstdFlags)
	log.SetOutput(io.MultiWriter(f, os.Stderr))
	go func() {
		t := time.NewTicker(2 * time.Second)
		for range t.C {
			_ = f.Sync()
		}
	}()
	return logPath
}

// iconFromICO 从嵌入式 ICO 读取首个 32bpp DIB 并创建 HICON。
func iconFromICO(data []byte) (windows.Handle, error) {
	if len(data) < 22 {
		return 0, errors.New("ico too short")
	}
	if binary.LittleEndian.Uint16(data[0:2]) != 0 || binary.LittleEndian.Uint16(data[2:4]) != 1 {
		return 0, errors.New("unsupported ico header")
	}
	w := int(data[6])
	h := int(data[7])
	bitCount := binary.LittleEndian.Uint16(data[12:14])
	imageSize := binary.LittleEndian.Uint32(data[14:18])
	offset := binary.LittleEndian.Uint32(data[18:22])
	if bitCount != 32 || offset+imageSize > uint32(len(data)) {
		return 0, errors.New("unsupported ico image format")
	}
	dib := append([]byte(nil), data[offset:offset+imageSize]...)
	// 保留 ICO 内原始的 biHeight（XOR+AND mask 总高）；改写为 w/h 会让
	// CreateIconFromResourceEx 把 AND mask 当成图像像素，导致图标下半截丢失。
	hicon, _, err := pCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&dib[0])), uintptr(len(dib)), 1, 0x00030000,
		uintptr(w), uintptr(h), 0,
	)
	if hicon == 0 {
		return 0, err
	}
	return windows.Handle(hicon), nil
}

func notifyTray(msg uint32, hwnd windows.Handle, icon windows.Handle, tip string) {
	var tipBuf [128]uint16
	if tipUTF16, err := windows.UTF16FromString(tip); err == nil {
		copy(tipBuf[:], tipUTF16)
	}
	d := notifyIconDataW{
		Size:            uint32(unsafe.Sizeof(notifyIconDataW{})),
		Wnd:             hwnd,
		ID:              1,
		Flags:           nifMessage | nifIcon | nifTip,
		CallbackMessage: wmTrayCallback,
		Icon:            icon,
		Tip:             tipBuf,
	}
	pShellNotifyIconW.Call(uintptr(msg), uintptr(unsafe.Pointer(&d)))
}

var wndProcPtr = windows.NewCallback(func(hwnd windows.Handle, umsg uint32, wparam uintptr, lparam uintptr) uintptr {
	switch umsg {
	case wmTrayCallback:
		// Explorer 通过 SendMessageTimeout 同步调用 WndProc 投递托盘事件，不会进入 GetMessageW 队列
		event := uint32(lparam & 0xffff)
		if event == wmRButtonUp || event == wmLButtonUp {
			pPostMessageW.Call(uintptr(hwnd), wmShowMenu, 0, 0)
		}
		return 0
	case 0x0002: // WM_DESTROY
		pPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := pDefWindowProcW.Call(uintptr(hwnd), uintptr(umsg), wparam, lparam)
	return ret
})

func showTrayMenu(hwnd windows.Handle, panelURL, logPath string) bool {
	menu, _, _ := pCreatePopupMenu.Call()
	if menu == 0 {
		return false
	}
	pAppendMenuW.Call(menu, 0, menuOpenPanel, uintptr(unsafe.Pointer(utf16Ptr("打开管理面板"))))
	pAppendMenuW.Call(menu, 0, menuOpenLog, uintptr(unsafe.Pointer(utf16Ptr("查看日志"))))
	pAppendMenuW.Call(menu, mfSeparator, 0, 0)
	pAppendMenuW.Call(menu, 0, menuExit, uintptr(unsafe.Pointer(utf16Ptr("退出网关"))))

	var pt point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWindow.Call(uintptr(hwnd))
	cmd, _, _ := pTrackPopupMenu.Call(menu, tpmReturnCmd, uintptr(pt.X), uintptr(pt.Y), 0, uintptr(hwnd), 0)
	pDestroyMenu.Call(menu)
	// 让后续菜单点击能正常关闭托盘菜单
	pPostMessageW.Call(uintptr(hwnd), 0, 0, 0)

	switch cmd {
	case menuOpenPanel:
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", panelURL).Start()
	case menuOpenLog:
		_ = exec.Command("notepad.exe", logPath).Start()
	case menuExit:
		return true
	}
	return false
}

// serveAndWait 启动 HTTP 服务并进入托盘消息循环；托盘选择退出时优雅关闭。
func serveAndWait(srv *http.Server, sched *scheduler.Scheduler, panelURL, logPath string) {
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("HTTP 服务退出: %v", err)
			requestTrayExit()
		}
	}()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	icoData, err := trayIconFS.ReadFile("tray.ico")
	if err != nil {
		log.Printf("读取托盘图标失败: %v", err); return
	}
	icon, err := iconFromICO(icoData)
	if err != nil {
		log.Printf("解析托盘图标失败: %v", err); return
	}
	defer pDestroyIcon.Call(uintptr(icon))

	clsName := utf16Ptr("ChinaCPATrayClass")
	wc := wndClassExW{
		Size:      uint32(unsafe.Sizeof(wndClassExW{})),
		WndProc:   wndProcPtr,
		ClassName: clsName,
	}
	pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, _ := pCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(clsName)), uintptr(unsafe.Pointer(utf16Ptr("ChinaCPA"))), 0,
		0, 0, 0, 0, 0, 0, 0, 0,
	)
	if hwnd == 0 || windows.Handle(hwnd) == windows.InvalidHandle {
		log.Printf("创建托盘窗口失败: %v", err); sched.Stop(); return
	}
	trayHWND = windows.Handle(hwnd)

	notifyTray(nimAdd, trayHWND, icon, "ChinaCPA 网关 "+panelURL)
	defer notifyTray(nimDelete, trayHWND, 0, "")

	for {
		var m winMsg
		ret, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if ret == 0 || ret == uintptr(^uint32(0)) {
			break
		}
		switch m.Message {
		case wmShowMenu:
			if showTrayMenu(trayHWND, panelURL, logPath) {
				pPostQuitMessage.Call(0)
			}
		case wmQuitApp:
			pPostQuitMessage.Call(0)
		default:
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}

	sched.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

var trayHWND windows.Handle

func requestTrayExit() {
	if trayHWND != 0 {
		pPostMessageW.Call(uintptr(trayHWND), wmQuitApp, 0, 0)
	}
}
