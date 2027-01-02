package main

import (
	"os"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Use TokenUser, not the default owner (which can be Administrators). The
// process and pipe must never acquire a default or inherited group ACL.
func userSecurity() (string, *windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", nil, err
	}
	sid := user.User.Sid.String()
	if sid == "" {
		return "", nil, windows.ERROR_INVALID_SID
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	return sid, sd, err
}

func harden() error {
	// The Go runtime configures WER before main. Reject an override, don't
	// try to undo it after the fact. The launcher supplies a null stderr.
	if _, set := os.LookupEnv("GOTRACEBACK"); set {
		return windows.ERROR_INVALID_PARAMETER
	}
	_, sd, err := userSecurity()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return windows.ERROR_INVALID_SID
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return windows.ERROR_INVALID_ACL
	}
	return windows.SetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, acl, nil)
}

// The variable names the read end of a fresh anonymous pipe on the launcher's
// explicit handle list. Only the service owns the write end. Not a credential.
func serviceLifetime() (*os.File, error) {
	n, err := strconv.ParseUint(os.Getenv("AVAULT_OP_LIFETIME"), 10, 64)
	if err != nil || n == 0 || n == uint64(os.Stdin.Fd()) || n == uint64(os.Stdout.Fd()) || n == uint64(os.Stderr.Fd()) {
		return nil, windows.ERROR_INVALID_HANDLE
	}
	for _, h := range []windows.Handle{windows.Handle(n), windows.Handle(os.Stdin.Fd()), windows.Handle(os.Stdout.Fd())} {
		if kind, err := windows.GetFileType(h); err != nil || kind != windows.FILE_TYPE_PIPE {
			return nil, windows.ERROR_INVALID_HANDLE
		}
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
			return nil, err
		}
	}
	return os.NewFile(uintptr(n), "lifetime"), nil
}

func (b *binding) pipeName(sid string) string {
	name := `\\.\pipe\avault-op-v1-` + sid + "-" + b.Source
	if b.Once != "" {
		name += "-" + b.Once
	}
	return name
}

func (b *binding) claim() (*namedPipe, error) {
	sid, sd, err := userSecurity()
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(b.pipeName(sid))
	if err != nil {
		return nil, err
	}
	var sa windows.SecurityAttributes
	sa.Length = uint32(unsafe.Sizeof(sa))
	sa.SecurityDescriptor = sd
	h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, 65536, 65536, 0, &sa)
	if err != nil {
		return nil, err
	}
	return &namedPipe{h: h}, nil
}
