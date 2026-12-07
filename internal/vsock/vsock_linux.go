//go:build linux

package vsock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// why: Go's net.FileListener and net.FileConn reject AF_VSOCK sockets; wrapping a SOCK_NONBLOCK os.File lets Go's
// runtime netpoller drive Accept, Read, Write, deadlines, and the EINPROGRESS writability wait on Connect without a
// third-party dependency.
type listener struct {
	file  *os.File
	local Addr
}

func Listen(port uint32) (net.Listener, error) {
	if port == 0 {
		return nil, errors.New("vsock: port must be nonzero")
	}
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("vsock: socket: %w", err)
	}
	sa := &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("vsock: bind port %d: %w", port, err)
	}
	if err := unix.Listen(fd, unix.SOMAXCONN); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("vsock: listen port %d: %w", port, err)
	}
	local := Addr{CID: unix.VMADDR_CID_ANY, Port: port}
	if got, err := unix.Getsockname(fd); err == nil {
		if vm, ok := got.(*unix.SockaddrVM); ok {
			local = Addr{CID: vm.CID, Port: vm.Port}
		}
	}
	return &listener{file: os.NewFile(uintptr(fd), fmt.Sprintf("vsock-listen:%d", port)), local: local}, nil
}

func (l *listener) Accept() (net.Conn, error) {
	raw, err := l.file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var (
		nfd       int
		peer      unix.Sockaddr
		acceptErr error
	)
	err = raw.Read(func(fd uintptr) bool {
		nfd, peer, acceptErr = unix.Accept4(int(fd), unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC)
		if errors.Is(acceptErr, unix.EAGAIN) || errors.Is(acceptErr, unix.EWOULDBLOCK) {
			return false
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if acceptErr != nil {
		return nil, acceptErr
	}
	remote := Addr{}
	if vm, ok := peer.(*unix.SockaddrVM); ok {
		remote = Addr{CID: vm.CID, Port: vm.Port}
	}
	f := os.NewFile(uintptr(nfd), fmt.Sprintf("vsock:%s", remote))
	return &conn{file: f, local: l.local, remote: remote}, nil
}

func (l *listener) Close() error { return l.file.Close() }

func (l *listener) Addr() net.Addr { return l.local }

func DialContext(ctx context.Context, cid, port uint32) (net.Conn, error) {
	if port == 0 {
		return nil, errors.New("vsock: port must be nonzero")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("vsock: socket: %w", err)
	}
	remote := Addr{CID: cid, Port: port}
	connectErr := unix.Connect(fd, &unix.SockaddrVM{CID: cid, Port: port})
	file := os.NewFile(uintptr(fd), fmt.Sprintf("vsock:%s", remote))
	if deadline, ok := ctx.Deadline(); ok {
		_ = file.SetWriteDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = file.SetWriteDeadline(time.Unix(1, 0)) })
	defer stop()

	if errors.Is(connectErr, unix.EINPROGRESS) {
		raw, err := file.SyscallConn()
		if err != nil {
			file.Close()
			return nil, err
		}
		var optErr error
		if werr := raw.Write(func(u uintptr) bool {
			soErr, gerr := unix.GetsockoptInt(int(u), unix.SOL_SOCKET, unix.SO_ERROR)
			if gerr != nil {
				optErr = gerr
				return true
			}
			if soErr != 0 {
				connectErr = syscall.Errno(soErr)
				return true
			}
			if _, perr := unix.Getpeername(int(u)); perr != nil {
				if errors.Is(perr, unix.ENOTCONN) {
					return false
				}
				connectErr = perr
				return true
			}
			connectErr = nil
			return true
		}); werr != nil {
			file.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, werr
		}
		if optErr != nil {
			file.Close()
			return nil, optErr
		}
	}
	if connectErr != nil {
		file.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("vsock: dial %s: %w", remote, connectErr)
	}
	_ = file.SetWriteDeadline(time.Time{})
	local := Addr{}
	if got, err := unix.Getsockname(fd); err == nil {
		if vm, ok := got.(*unix.SockaddrVM); ok {
			local = Addr{CID: vm.CID, Port: vm.Port}
		}
	}
	return &conn{file: file, local: local, remote: remote}, nil
}

type conn struct {
	file   *os.File
	local  Addr
	remote Addr
}

func (c *conn) Read(b []byte) (int, error)         { return c.file.Read(b) }
func (c *conn) Write(b []byte) (int, error)        { return c.file.Write(b) }
func (c *conn) Close() error                       { return c.file.Close() }
func (c *conn) LocalAddr() net.Addr                { return c.local }
func (c *conn) RemoteAddr() net.Addr               { return c.remote }
func (c *conn) SetDeadline(t time.Time) error      { return c.file.SetDeadline(t) }
func (c *conn) SetReadDeadline(t time.Time) error  { return c.file.SetReadDeadline(t) }
func (c *conn) SetWriteDeadline(t time.Time) error { return c.file.SetWriteDeadline(t) }
