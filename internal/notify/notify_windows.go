//go:build windows && !clionly

package notify

import (
	"fmt"
	"html"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"keyline6/internal/sanitize"
)

var (
	modCombase = windows.NewLazySystemDLL("combase.dll")

	procRoInitialize           = modCombase.NewProc("RoInitialize")
	procRoUninitialize         = modCombase.NewProc("RoUninitialize")
	procRoActivateInstance     = modCombase.NewProc("RoActivateInstance")
	procRoGetActivationFactory = modCombase.NewProc("RoGetActivationFactory")
	procWindowsCreateString    = modCombase.NewProc("WindowsCreateString")
	procWindowsDeleteString    = modCombase.NewProc("WindowsDeleteString")
)

const (
	roInitMultithreaded = 1
	rpcEChangedMode     = 0x80010106
)

// GUIDs for WinRT COM interfaces used without HKCU registry writes.
var (
	iidIXmlDocumentIO = windows.GUID{
		Data1: 0x6cd0e74e, Data2: 0xee65, Data3: 0x4489,
		Data4: [8]byte{0x9e, 0xbf, 0xca, 0x43, 0xe8, 0x7b, 0xa6, 0x37},
	}
	iidIToastNotificationManagerStatics = windows.GUID{
		Data1: 0x50ac103f, Data2: 0xd235, Data3: 0x4598,
		Data4: [8]byte{0xbb, 0xef, 0x98, 0xfe, 0x4d, 0x1a, 0x3a, 0xd4},
	}
	iidIToastNotificationFactory = windows.GUID{
		Data1: 0x04124b20, Data2: 0x82c6, Data3: 0x4229,
		Data4: [8]byte{0xb1, 0x09, 0xfd, 0x9e, 0xd4, 0x66, 0x2b, 0x53},
	}
)

type comObject struct {
	vtbl *[16]uintptr
}

func (o *comObject) queryInterface(iid *windows.GUID) (*comObject, error) {
	var out *comObject
	hr, _, _ := syscall.SyscallN(o.vtbl[0], uintptr(unsafe.Pointer(o)), uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out)))
	if hr != 0 || out == nil {
		return nil, fmt.Errorf("QueryInterface hr=0x%x", hr)
	}
	return out, nil
}

func (o *comObject) release() {
	if o != nil {
		_, _, _ = syscall.SyscallN(o.vtbl[2], uintptr(unsafe.Pointer(o)))
	}
}

type winrtNotifier struct {
	appID    string
	enabled  atomic.Bool
	fallback *CLIVisualNotifier
}

func newPlatformNotifier(opts Options) Notifier {
	n := &winrtNotifier{
		appID:    opts.AppID,
		fallback: NewCLIVisualNotifier(opts.Enabled, opts.OnVisualAlert),
	}
	n.enabled.Store(opts.Enabled)
	return n
}

func (n *winrtNotifier) Mode() string { return "winrt-com" }

func (n *winrtNotifier) Enabled() bool { return n.enabled.Load() }

func (n *winrtNotifier) SetEnabled(enabled bool) {
	n.enabled.Store(enabled)
	n.fallback.SetEnabled(enabled)
}

func (n *winrtNotifier) Notify(title, body string) error {
	if !n.enabled.Load() {
		return nil
	}
	cleanTitle := sanitize.SanitizeSingleLine(title)
	cleanBody := sanitize.SanitizeSingleLine(body)

	// Attempt direct WinRT COM toast without PowerShell or HKCU writes.
	// If no Start-Menu AUMID shortcut is registered (or headless session),
	// fall back cleanly to the in-terminal visual alert.
	if err := showWinRTToast(n.appID, cleanTitle, cleanBody); err != nil {
		return n.fallback.Notify(cleanTitle, cleanBody)
	}
	return nil
}

func showWinRTToast(appID, title, body string) error {
	if err := modCombase.Load(); err != nil {
		return err
	}
	hr, _, _ := procRoInitialize.Call(roInitMultithreaded)
	if hr != 0 && hr != 1 && hr != rpcEChangedMode {
		return fmt.Errorf("RoInitialize hr=0x%x", hr)
	}
	if hr == 0 || hr == 1 {
		defer procRoUninitialize.Call()
	}

	xmlStr := fmt.Sprintf(
		`<toast><visual><binding template="ToastGeneric"><text>%s</text><text>%s</text></binding></visual></toast>`,
		html.EscapeString(title),
		html.EscapeString(body),
	)

	xmlDoc, err := roActivateInstance("Windows.Data.Xml.Dom.XmlDocument")
	if err != nil {
		return err
	}
	defer xmlDoc.release()

	xmlIO, err := xmlDoc.queryInterface(&iidIXmlDocumentIO)
	if err != nil {
		return err
	}
	defer xmlIO.release()

	hXML, err := newHString(xmlStr)
	if err != nil {
		return err
	}
	defer deleteHString(hXML)

	// IXmlDocumentIO::LoadXml is slot 6 (after IInspectable 0..5).
	hr, _, _ = syscall.SyscallN(xmlIO.vtbl[6], uintptr(unsafe.Pointer(xmlIO)), uintptr(hXML))
	if hr != 0 {
		return fmt.Errorf("LoadXml hr=0x%x", hr)
	}

	mgrFactory, err := roGetActivationFactory("Windows.UI.Notifications.ToastNotificationManager", &iidIToastNotificationManagerStatics)
	if err != nil {
		return err
	}
	defer mgrFactory.release()

	hAppID, err := newHString(appID)
	if err != nil {
		return err
	}
	defer deleteHString(hAppID)

	// IToastNotificationManagerStatics::CreateToastNotifierWithId is slot 7.
	var toastNotifier *comObject
	hr, _, _ = syscall.SyscallN(mgrFactory.vtbl[7], uintptr(unsafe.Pointer(mgrFactory)), uintptr(hAppID), uintptr(unsafe.Pointer(&toastNotifier)))
	if hr != 0 || toastNotifier == nil {
		return fmt.Errorf("CreateToastNotifierWithId hr=0x%x", hr)
	}
	defer toastNotifier.release()

	notifFactory, err := roGetActivationFactory("Windows.UI.Notifications.ToastNotification", &iidIToastNotificationFactory)
	if err != nil {
		return err
	}
	defer notifFactory.release()

	// IToastNotificationFactory::CreateToastNotification is slot 6.
	var toastNotif *comObject
	hr, _, _ = syscall.SyscallN(notifFactory.vtbl[6], uintptr(unsafe.Pointer(notifFactory)), uintptr(unsafe.Pointer(xmlDoc)), uintptr(unsafe.Pointer(&toastNotif)))
	if hr != 0 || toastNotif == nil {
		return fmt.Errorf("CreateToastNotification hr=0x%x", hr)
	}
	defer toastNotif.release()

	// IToastNotifier::Show is slot 6.
	hr, _, _ = syscall.SyscallN(toastNotifier.vtbl[6], uintptr(unsafe.Pointer(toastNotifier)), uintptr(unsafe.Pointer(toastNotif)))
	if hr != 0 {
		return fmt.Errorf("ToastNotifier.Show hr=0x%x", hr)
	}
	return nil
}

func newHString(s string) (windows.Handle, error) {
	u16 := utf16.Encode([]rune(s))
	var ptr *uint16
	if len(u16) > 0 {
		ptr = &u16[0]
	}
	var h windows.Handle
	hr, _, _ := procWindowsCreateString.Call(uintptr(unsafe.Pointer(ptr)), uintptr(len(u16)), uintptr(unsafe.Pointer(&h)))
	if hr != 0 {
		return 0, fmt.Errorf("WindowsCreateString hr=0x%x", hr)
	}
	return h, nil
}

func deleteHString(h windows.Handle) {
	if h != 0 {
		_, _, _ = procWindowsDeleteString.Call(uintptr(h))
	}
}

func roActivateInstance(classID string) (*comObject, error) {
	hClass, err := newHString(classID)
	if err != nil {
		return nil, err
	}
	defer deleteHString(hClass)

	var inst *comObject
	hr, _, _ := procRoActivateInstance.Call(uintptr(hClass), uintptr(unsafe.Pointer(&inst)))
	if hr != 0 || inst == nil {
		return nil, fmt.Errorf("RoActivateInstance(%s) hr=0x%x", classID, hr)
	}
	return inst, nil
}

func roGetActivationFactory(classID string, iid *windows.GUID) (*comObject, error) {
	hClass, err := newHString(classID)
	if err != nil {
		return nil, err
	}
	defer deleteHString(hClass)

	var factory *comObject
	hr, _, _ := procRoGetActivationFactory.Call(uintptr(hClass), uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&factory)))
	if hr != 0 || factory == nil {
		return nil, fmt.Errorf("RoGetActivationFactory(%s) hr=0x%x", classID, hr)
	}
	return factory, nil
}
