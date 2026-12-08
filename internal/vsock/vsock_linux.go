//go:build linux

package vsock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// why: Go's net.FileListener and net.FileConn reject AF_VSOCK sockets; wrapping a SOCK_NONBLOCK os.File lets Go's
// runtime netpoller drive Accept, Read, Write, deadlines, and the EINPROGRESS writability wait on Connect without a
// third-party dependency.
type listener struct {
	file   *os.File
	local  Addr
	closed atomic.Bool
}

// why: os.File wraps deadline and close errors in *os.PathError, which lacks Temporary() and fails net.Error checks
// such as net/http's abortPendingRead; *net.OpError preserves timeout, temporary, and net.ErrClosed contracts.
func opErr(op string, local, remote net.Addr, err error) error {
	if err == nil || err == io.EOF {
		return err
	}
	if pe, ok := errors.AsType[*os.PathError](err); ok {
		err = pe.Err
	}
	if errors.Is(err, os.ErrClosed) {
		err = net.ErrClosed
	}
	return &net.OpError{Op: op, Net: "vsock", Source: local, Addr: remote, Err: err}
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
		return nil, opErr("accept", nil, l.local, err)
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
		if l.closed.Load() && !errors.Is(err, os.ErrDeadlineExceeded) {
			err = net.ErrClosed
		}
		return nil, opErr("accept", nil, l.local, err)
	}
	if acceptErr != nil {
		return nil, opErr("accept", nil, l.local, acceptErr)
	}
	remote := Addr{}
	if vm, ok := peer.(*unix.SockaddrVM); ok {
		remote = Addr{CID: vm.CID, Port: vm.Port}
	}
	f := os.NewFile(uintptr(nfd), fmt.Sprintf("vsock:%s", remote))
	return &conn{file: f, local: l.local, remote: remote}, nil
}

func (l *listener) Close() error {
	l.closed.Store(true)
	return opErr("close", nil, l.local, l.file.Close())
}

func (l *listener) Addr() net.Addr { return l.local }

func DialContext(ctx context.Context, cid, port uint32) (net.Conn, error) {
	if port == 0 {
		return nil, errors.New("vsock: port must be nonzero")
	}
	remote := Addr{CID: cid, Port: port}
	if err := ctx.Err(); err != nil {
		return nil, opErr("dial", nil, remote, err)
	}
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("vsock: socket: %w", err)
	}
	connectErr := unix.Connect(fd, &unix.SockaddrVM{CID: cid, Port: port})
	file := os.NewFile(uintptr(fd), fmt.Sprintf("vsock:%s", remote))
	if deadline, ok := ctx.Deadline(); ok {
		_ = file.SetWriteDeadline(deadline)
	}
	afterDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(afterDone)
		_ = file.SetWriteDeadline(time.Unix(1, 0))
	})
	var stopOnce sync.Once
	unwatch := func() {
		stopOnce.Do(func() {
			if !stop() {
				<-afterDone
			}
		})
	}
	var connected bool
	defer func() {
		unwatch()
		if !connected {
			_ = file.Close()
		}
	}()

	if errors.Is(connectErr, unix.EINPROGRESS) {
		raw, err := file.SyscallConn()
		if err != nil {
			return nil, opErr("dial", nil, remote, err)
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
			if err := ctx.Err(); err != nil {
				return nil, opErr("dial", nil, remote, err)
			}
			return nil, opErr("dial", nil, remote, werr)
		}
		if optErr != nil {
			return nil, opErr("dial", nil, remote, optErr)
		}
	}
	if connectErr != nil {
		if err := ctx.Err(); err != nil {
			return nil, opErr("dial", nil, remote, err)
		}
		return nil, opErr("dial", nil, remote, connectErr)
	}
	unwatch()
	if err := ctx.Err(); err != nil {
		return nil, opErr("dial", nil, remote, err)
	}
	_ = file.SetWriteDeadline(time.Time{})
	local := Addr{}
	if got, err := unix.Getsockname(fd); err == nil {
		if vm, ok := got.(*unix.SockaddrVM); ok {
			local = Addr{CID: vm.CID, Port: vm.Port}
		}
	}
	connected = true
	return &conn{file: file, local: local, remote: remote}, nil
}

type conn struct {
	file   *os.File
	local  Addr
	remote Addr
}

func (c *conn) Read(b []byte) (int, error) {
	n, err := c.file.Read(b)
	return n, opErr("read", c.local, c.remote, err)
}

func (c *conn) Write(b []byte) (int, error) {
	n, err := c.file.Write(b)
	return n, opErr("write", c.local, c.remote, err)
}

func (c *conn) Close() error {
	return opErr("close", c.local, c.remote, c.file.Close())
}

func (c *conn) LocalAddr() net.Addr  { return c.local }
func (c *conn) RemoteAddr() net.Addr { return c.remote }

func (c *conn) SetDeadline(t time.Time) error {
	return opErr("set", nil, c.local, c.file.SetDeadline(t))
}

func (c *conn) SetReadDeadline(t time.Time) error {
	return opErr("set", nil, c.local, c.file.SetReadDeadline(t))
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	return opErr("set", nil, c.local, c.file.SetWriteDeadline(t))
}
