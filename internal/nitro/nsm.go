package nitro

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/fxamacker/cbor/v2"
)

const (
	nsmMaxRequestSize  = 0x1000
	nsmMaxResponseSize = 0x3000
	nsmIoctlMagic      = 0x0A
	iocWrite           = 1
	iocRead            = 2
	iocTypeShift       = 8
	iocSizeShift       = 16
	iocDirShift        = 30
)

type ioctlMessage struct {
	request  syscall.Iovec
	response syscall.Iovec
}

type nsmRequest struct {
	Attestation nsmAttestationRequest `cbor:"Attestation"`
}

type nsmAttestationRequest struct {
	UserData  []byte `cbor:"user_data"`
	Nonce     []byte `cbor:"nonce"`
	PublicKey []byte `cbor:"public_key"`
}

type nsmResponse struct {
	Attestation *nsmAttestationResponse `cbor:"Attestation"`
	Error       string                  `cbor:"Error"`
}

type nsmAttestationResponse struct {
	Document []byte `cbor:"document"`
}

type nsmDevice struct {
	file  *os.File
	ioctl func(fd, req uintptr, msg *ioctlMessage) syscall.Errno
}

// why: Linux include/uapi/linux/nsm.h defines NSM_IOCTL_RAW as _IOWR(0x0A, 0, struct nsm_raw) using asm-generic ioctl shifts on amd64 and arm64.
func nsmIoctlRequest() uintptr {
	size := uintptr(unsafe.Sizeof(ioctlMessage{}))
	return ((iocRead | iocWrite) << iocDirShift) | (size << iocSizeShift) | (nsmIoctlMagic << iocTypeShift)
}

func defaultIoctl(fd, req uintptr, msg *ioctlMessage) syscall.Errno {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(unsafe.Pointer(msg)))
	return errno
}

func openDefault() (session, error) {
	f, err := os.Open(devicePath)
	if err != nil {
		return nil, err
	}
	return &nsmDevice{file: f, ioctl: defaultIoctl}, nil
}

func (d *nsmDevice) Close() error {
	if d.file == nil {
		return nil
	}
	err := d.file.Close()
	d.file = nil
	return err
}

func (d *nsmDevice) Send(req nsmAttestationRequest) (nsmResponse, error) {
	if d.file == nil {
		return nsmResponse{}, errors.New("session is closed")
	}
	reqBytes, err := cbor.Marshal(nsmRequest{Attestation: req})
	if err != nil {
		return nsmResponse{}, err
	}
	if len(reqBytes) == 0 || len(reqBytes) > nsmMaxRequestSize {
		return nsmResponse{}, fmt.Errorf("request size %d outside 1..%d", len(reqBytes), nsmMaxRequestSize)
	}
	resBuf := make([]byte, nsmMaxResponseSize)
	var msg ioctlMessage
	msg.request.Base = &reqBytes[0]
	msg.request.SetLen(len(reqBytes))
	msg.response.Base = &resBuf[0]
	msg.response.SetLen(len(resBuf))
	errno := d.ioctl(d.file.Fd(), nsmIoctlRequest(), &msg)
	runtime.KeepAlive(reqBytes)
	runtime.KeepAlive(resBuf)
	runtime.KeepAlive(d.file)
	if errno != 0 {
		return nsmResponse{}, fmt.Errorf("ioctl failed on device with errno %w", errno)
	}
	if uint64(msg.response.Len) > uint64(len(resBuf)) {
		return nsmResponse{}, fmt.Errorf("response size %d exceeds buffer %d", msg.response.Len, len(resBuf))
	}
	var res nsmResponse
	if err := cbor.Unmarshal(resBuf[:msg.response.Len], &res); err != nil {
		return nsmResponse{}, err
	}
	return res, nil
}
