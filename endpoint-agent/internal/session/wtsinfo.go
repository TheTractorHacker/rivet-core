package session

// The layout of WTSINFOEXW (wtsapi32.h), kept outside the Windows-only file so its size and offsets are tested on every build host (the agent
// builds windows/amd64 and windows/arm64, which share the alignment rules of linux/amd64 and linux/arm64).

// WTS_SESSIONSTATE_LOCK / UNLOCK in WTSINFOEX_LEVEL1.SessionFlags (Windows 7 and Server 2008 R2 report them swapped; those are out of support).
const (
	wtsSessionStateLock   = 0
	wtsSessionStateUnlock = 1
)

// wtsInfoExLevel1 is WTSINFOEX_LEVEL1_W.
type wtsInfoExLevel1 struct {
	SessionID      uint32
	SessionState   int32
	SessionFlags   int32
	WinStationName [33]uint16
	UserName       [21]uint16
	DomainName     [18]uint16
	LogonTime      int64
	ConnectTime    int64
	DisconnectTime int64
	LastInputTime  int64
	CurrentTime    int64
	IncomingBytes  uint32
	OutgoingBytes  uint32
	IncomingFrames uint32
	OutgoingFrames uint32
	IncomingCompr  uint32
	OutgoingCompr  uint32
}

// wtsInfoEx is WTSINFOEXW (the union is 8-byte aligned).
type wtsInfoEx struct {
	Level uint32
	_     uint32
	Data  wtsInfoExLevel1
}
