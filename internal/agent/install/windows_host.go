//go:build windows

package install

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// The local-account and LSA policy APIs are not wrapped by x/sys/windows,
// so we call them directly. NewLazySystemDLL only loads from System32,
// which avoids DLL-planting attacks.
var (
	netapi32                    = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserAdd              = netapi32.NewProc("NetUserAdd")
	procNetUserDel              = netapi32.NewProc("NetUserDel")
	procNetUserSetInfo          = netapi32.NewProc("NetUserSetInfo")
	procNetLocalGroupAddMembers = netapi32.NewProc("NetLocalGroupAddMembers")
	procNetLocalGroupDelMembers = netapi32.NewProc("NetLocalGroupDelMembers")

	advapi32                   = windows.NewLazySystemDLL("advapi32.dll")
	procLsaOpenPolicy          = advapi32.NewProc("LsaOpenPolicy")
	procLsaClose               = advapi32.NewProc("LsaClose")
	procLsaAddAccountRights    = advapi32.NewProc("LsaAddAccountRights")
	procLsaRemoveAccountRights = advapi32.NewProc("LsaRemoveAccountRights")
	procLsaNtStatusToWinError  = advapi32.NewProc("LsaNtStatusToWinError")
)

const (
	verNTDomainController = 2 // OSVERSIONINFOEX.wProductType

	userPrivUser          = 1       // USER_PRIV_USER
	ufScript              = 0x1     // required flag for NetUserAdd
	ufPasswdCantChange    = 0x40    // UF_PASSWD_CANT_CHANGE
	ufDontExpirePasswd    = 0x10000 // UF_DONT_EXPIRE_PASSWD
	nerrUserNotFound      = 2221
	nerrSuccess           = 0
	errMemberInAlias      = 1378 // ERROR_MEMBER_IN_ALIAS: already a member
	errMemberNotInAlias   = 1377
	statusObjNameNotFound = 0xC0000034 // no rights assigned to the SID

	policyCreateAccount = 0x00000010
	policyLookupNames   = 0x00000800
)

// userInfo1 is USER_INFO_1.
type userInfo1 struct {
	name, password *uint16
	passwordAge    uint32
	priv           uint32
	homeDir        *uint16
	comment        *uint16
	flags          uint32
	scriptPath     *uint16
}

// OSWindowsHost is the real WindowsHost.
type OSWindowsHost struct {
	Warnf func(format string, args ...any)
}

func (OSWindowsHost) IsDomainController() (bool, error) {
	return windows.RtlGetVersion().ProductType == verNTDomainController, nil
}

func (OSWindowsHost) UserExists(name string) bool {
	n, _ := windows.UTF16PtrFromString(name)
	var buf *byte
	if err := windows.NetUserGetInfo(nil, n, 0, &buf); err != nil {
		return false
	}
	windows.NetApiBufferFree(buf)
	return true
}

func netErr(op string, r uintptr) error {
	if r == nerrSuccess {
		return nil
	}
	return fmt.Errorf("%s: %w", op, syscall.Errno(r))
}

// CreateUser calls NetUserAdd. Unlike `net user NAME PASSWORD /add`, the
// password never appears on a command line, where other processes could
// read it.
func (OSWindowsHost) CreateUser(name, password, comment string) error {
	ui := userInfo1{priv: userPrivUser, flags: ufScript | ufPasswdCantChange | ufDontExpirePasswd}
	ui.name, _ = windows.UTF16PtrFromString(name)
	ui.password, _ = windows.UTF16PtrFromString(password)
	ui.comment, _ = windows.UTF16PtrFromString(comment)
	var parmErr uint32
	r, _, _ := procNetUserAdd.Call(0, 1, uintptr(unsafe.Pointer(&ui)), uintptr(unsafe.Pointer(&parmErr)))
	return netErr("NetUserAdd", r)
}

// SetPassword uses NetUserSetInfo level 1003 (USER_INFO_1003: password).
func (OSWindowsHost) SetPassword(name, password string) error {
	n, _ := windows.UTF16PtrFromString(name)
	p, _ := windows.UTF16PtrFromString(password)
	info := struct{ password *uint16 }{p}
	var parmErr uint32
	r, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(n)), 1003, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parmErr)))
	return netErr("NetUserSetInfo", r)
}

func (OSWindowsHost) DeleteUser(name string) error {
	n, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procNetUserDel.Call(0, uintptr(unsafe.Pointer(n)))
	if r == nerrUserNotFound {
		return nil
	}
	return netErr("NetUserDel", r)
}

func (OSWindowsHost) LookupSID(account string) (string, error) {
	sid, _, _, err := windows.LookupSID("", account)
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}

// administratorsName resolves the local name of BUILTIN\Administrators from
// its SID; the group APIs want a name, and the name is localized.
func administratorsName() (*uint16, error) {
	sid, err := windows.StringToSid(SIDAdministrators)
	if err != nil {
		return nil, err
	}
	name, _, _, err := sid.LookupAccount("")
	if err != nil {
		return nil, err
	}
	return windows.UTF16PtrFromString(name)
}

func groupMembers(proc *windows.LazyProc, sidStr string, ignore uintptr) error {
	group, err := administratorsName()
	if err != nil {
		return err
	}
	sid, err := windows.StringToSid(sidStr)
	if err != nil {
		return err
	}
	member := struct{ sid *windows.SID }{sid} // LOCALGROUP_MEMBERS_INFO_0
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(group)), 0, uintptr(unsafe.Pointer(&member)), 1)
	if r == ignore {
		return nil
	}
	return netErr(proc.Name, r)
}

func (OSWindowsHost) AddToAdministrators(sid string) error {
	return groupMembers(procNetLocalGroupAddMembers, sid, errMemberInAlias)
}

func (OSWindowsHost) RemoveFromAdministrators(sid string) error {
	return groupMembers(procNetLocalGroupDelMembers, sid, errMemberNotInAlias)
}

// lsaRights opens the local security policy and adds or removes rights.
// This is the API behind secpol.msc's "User Rights Assignment".
func lsaRights(add bool, sidStr string, rights []string) error {
	sid, err := windows.StringToSid(sidStr)
	if err != nil {
		return err
	}
	var attrs windows.OBJECT_ATTRIBUTES
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var h uintptr
	st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs)), policyCreateAccount|policyLookupNames, uintptr(unsafe.Pointer(&h)))
	if err := lsaErr("LsaOpenPolicy", st); err != nil {
		return err
	}
	defer procLsaClose.Call(h)
	us := make([]windows.NTUnicodeString, len(rights))
	for i, r := range rights {
		u, err := windows.NewNTUnicodeString(r)
		if err != nil {
			return err
		}
		us[i] = *u
	}
	if add {
		st, _, _ = procLsaAddAccountRights.Call(h, uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&us[0])), uintptr(len(us)))
		return lsaErr("LsaAddAccountRights", st)
	}
	st, _, _ = procLsaRemoveAccountRights.Call(h, uintptr(unsafe.Pointer(sid)), 0, uintptr(unsafe.Pointer(&us[0])), uintptr(len(us)))
	if uint32(st) == statusObjNameNotFound {
		return nil // the account held none of these rights
	}
	return lsaErr("LsaRemoveAccountRights", st)
}

func lsaErr(op string, status uintptr) error {
	if status == 0 {
		return nil
	}
	code, _, _ := procLsaNtStatusToWinError.Call(status)
	return fmt.Errorf("%s: %w", op, syscall.Errno(code))
}

func (OSWindowsHost) AddRights(sid string, rights []string) error {
	return lsaRights(true, sid, rights)
}
func (OSWindowsHost) RemoveRights(sid string, rights []string) error {
	return lsaRights(false, sid, rights)
}

// SetDirACL gives each SID full control of dir and everything below it,
// and marks the DACL protected so nothing is inherited from ProgramData
// (whose default ACL lets every user read).
func (OSWindowsHost) SetDirACL(dir string, sids []string) error {
	var entries []windows.EXPLICIT_ACCESS
	for _, s := range sids {
		sid, err := windows.StringToSid(s)
		if err != nil {
			return err
		}
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func (OSWindowsHost) RemoveService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return nil // not installed
	}
	StopAndWait(s)
	if err := s.Delete(); err != nil {
		s.Close()
		return err
	}
	// The SCM deletes asynchronously once every handle is closed; wait until
	// the name is free so CreateService does not fail with "marked for
	// deletion".
	s.Close()
	for i := 0; i < 20; i++ {
		s2, err := m.OpenService(name)
		if err != nil {
			return nil
		}
		s2.Close()
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("service is marked for deletion but still exists; close services.msc and retry")
}

func (OSWindowsHost) CreateService(c ServiceConfig) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.CreateService(c.Name, c.Binary, mgr.Config{
		DisplayName:      c.DisplayName,
		Description:      c.Description,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true, // let networking settle after boot
		ServiceStartName: c.StartName,
		Password:         c.Password,
	}, c.Args...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()
	// Restart 5s after each crash; reset the failure count after a day.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400); err != nil {
		return fmt.Errorf("set recovery actions: %w", err)
	}
	return s.Start()
}

// StopProcesses uses taskkill, which (unlike a plain TerminateProcess) may
// end a process that runs as another account when we are an administrator.
// It exits 0 when no process matches the filter.
func (OSWindowsHost) StopProcesses(prefix string) error {
	taskkill := filepath.Join(os.Getenv("SystemRoot"), "System32", "taskkill.exe")
	out, err := exec.Command(taskkill, "/F", "/FI", "IMAGENAME eq "+prefix+"*").CombinedOutput()
	if err != nil {
		return fmt.Errorf("taskkill: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (h OSWindowsHost) Warn(msg string) {
	if h.Warnf != nil {
		h.Warnf("%s", msg)
	}
}

// StopAndWait asks the service to stop and waits up to 15s for it.
func StopAndWait(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	if err != nil {
		return
	}
	for i := 0; i < 30 && st.State != svc.Stopped; i++ {
		time.Sleep(500 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return
		}
	}
}
