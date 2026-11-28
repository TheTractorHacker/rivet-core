//go:build windows

package session

// UNVERIFIED on a real Windows machine (lane B2): cross-compiled, vetted and unit-tested on Linux only (the parts that are pure). The Windows
// verification plan must cover: the console session of a logged-on user is listed Active, Console, not Remote; a locked console is Locked; an
// RDP session is Remote with its user; a disconnected (fast user switching or RDP) session is not Active; session 0 and the RDP listener are
// never eligible (no user).

import (
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modwtsapi32                     = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformationW = modwtsapi32.NewProc("WTSQuerySessionInformationW")
)

// WTS_INFO_CLASS values used here.
const (
	wtsUserName           = 5
	wtsDomainName         = 7
	wtsClientProtocolType = 16
	wtsSessionInfoEx      = 25
)

// WTS discovers the sessions of this Windows machine through the Terminal Services API.
type WTS struct{}

// System is the provider of this OS.
func System() Provider { return WTS{} }

// WTSAvailable reports whether the Terminal Services API can be used (wtsapi32.dll loads and lists sessions).
func WTSAvailable() bool {
	if modwtsapi32.Load() != nil || procWTSQuerySessionInformationW.Find() != nil {
		return false
	}
	var p *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &p, &n); err != nil {
		return false
	}
	windows.WTSFreeMemory(uintptr(unsafe.Pointer(p)))
	return true
}

func querySession(id uint32, class uint32) ([]byte, bool) {
	if procWTSQuerySessionInformationW.Find() != nil {
		return nil, false
	}
	var buf *byte
	var n uint32
	r, _, _ := procWTSQuerySessionInformationW.Call(0, uintptr(id), uintptr(class), uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return nil, false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	if n > 1<<16 {
		n = 1 << 16
	}
	return append([]byte(nil), unsafe.Slice(buf, n)...), true
}

func queryString(id uint32, class uint32) string {
	b, ok := querySession(id, class)
	if !ok || len(b) < 2 {
		return ""
	}
	u := unsafe.Slice((*uint16)(unsafe.Pointer(&b[0])), len(b)/2)
	return windows.UTF16ToString(u)
}

// Discover lists every session of the machine. Session 0 (services) and the RDP listener carry no user and are listed but never eligible.
func (WTS) Discover() (List, error) {
	l := List{Source: SourceWTS, FoldCase: true}
	var p *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &p, &n); err != nil {
		return l, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(p)))
	console := windows.WTSGetActiveConsoleSessionId()
	for _, si := range unsafe.Slice(p, n) {
		if len(l.Sessions) >= maxSessions {
			break
		}
		id := si.SessionID
		s := Session{
			ID:     strconv.FormatUint(uint64(id), 10),
			UID:    -1,
			User:   queryString(id, wtsUserName),
			Domain: queryString(id, wtsDomainName),
			State:  connectState(si.State),
			Active: si.State == windows.WTSActive,
			Seat:   windows.UTF16PtrToString(si.WindowStationName),
		}
		if id == 0 {
			s.User = "" // the services session is never a user's
		}
		if s.User != "" {
			s.Class = ClassUser
		}
		if b, ok := querySession(id, wtsClientProtocolType); ok && len(b) >= 2 {
			s.Remote = uint16(b[0])|uint16(b[1])<<8 == 2 // WTS_PROTOCOL_TYPE_RDP
		}
		s.Console = id == console && !s.Remote
		s.Type = "console"
		if s.Remote {
			s.Type = "rdp"
		}
		s.Locked = sessionLocked(id)
		l.Sessions = append(l.Sessions, s)
	}
	return l, nil
}

// sessionLocked reads WTSINFOEX_LEVEL1.SessionFlags. Unknown counts as not locked.
func sessionLocked(id uint32) bool {
	b, ok := querySession(id, wtsSessionInfoEx)
	var info wtsInfoEx
	if !ok || uintptr(len(b)) < unsafe.Sizeof(info) {
		return false
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info)), b)
	return info.Level == 1 && info.Data.SessionFlags == wtsSessionStateLock
}

func connectState(st uint32) string {
	switch st {
	case windows.WTSActive:
		return "active"
	case windows.WTSConnected:
		return "connected"
	case windows.WTSConnectQuery:
		return "connect_query"
	case windows.WTSShadow:
		return "shadow"
	case windows.WTSDisconnected:
		return "disconnected"
	case windows.WTSIdle:
		return "idle"
	case windows.WTSListen:
		return "listen"
	case windows.WTSReset:
		return "reset"
	case windows.WTSDown:
		return "down"
	case windows.WTSInit:
		return "init"
	}
	return "unknown"
}

// LogindPresent is false on Windows.
func LogindPresent() bool { return false }

// Available reports whether this OS offers a session source a job may run in: the Terminal Services API on Windows.
func Available() bool { return WTSAvailable() }
