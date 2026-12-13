package core

/*
#cgo CFLAGS: -I${SRCDIR}/../../xyris-core/target/release/include
#cgo LDFLAGS: -L${SRCDIR}/../../xyris-core/target/release -lxyris
#include "xyris.h"
#include <stdlib.h>
*/
import "C"
import (
	"errors"
	"runtime"
	"unsafe"
)

type Session struct {
	ptr *C.XyrisSession
}

func NewSession() *Session {
	s := &Session{ptr: C.xyris_session_create()}
	runtime.SetFinalizer(s, (*Session).Close)
	return s
}

func (s *Session) Close() {
	if s.ptr != nil {
		C.xyris_session_destroy(s.ptr)
		s.ptr = nil
	}
}

func (s *Session) Unlock(privKeyPath, passphrase string) error {
	cPath := C.CString(privKeyPath)
	defer C.free(unsafe.Pointer(cPath))

	var cPass *C.char
	if passphrase != "" {
		cPass = C.CString(passphrase)
		defer C.free(unsafe.Pointer(cPass))
	}

	err := C.xyris_session_unlock(s.ptr, cPath, cPass)
	return errorFromCode(err)
}

func (s *Session) Lock() {
	C.xyris_session_lock(s.ptr)
}

func (s *Session) IsUnlocked() bool {
	return C.xyris_session_is_unlocked(s.ptr) == 1
}

type ProgressCallback func(current, total uint64, path string)

func (s *Session) EncryptFile(src, dst string, cb ProgressCallback) error {
	cSrc := C.CString(src)
	cDst := C.CString(dst)
	defer C.free(unsafe.Pointer(cSrc))
	defer C.free(unsafe.Pointer(cDst))

	// For now, we don't pass a progress callback (use_progress=0)
	// The C API expects: session, src, dst, use_progress, callback, cb_ctx
	err := C.xyris_encrypt_file(s.ptr, C.CString(src), C.CString(dst), 0, nil, nil)
	return errorFromCode(err)
}

func (s *Session) DecryptFile(src, dst string, cb ProgressCallback) error {
	cSrc := C.CString(src)
	cDst := C.CString(dst)
	defer C.free(unsafe.Pointer(cSrc))
	defer C.free(unsafe.Pointer(cDst))

	err := C.xyris_decrypt_file(s.ptr, C.CString(src), C.CString(dst), 0, nil, nil)
	return errorFromCode(err)
}

func (s *Session) EncryptFolder(src, dst string, cb ProgressCallback) error {
	cSrc := C.CString(src)
	cDst := C.CString(dst)
	defer C.free(unsafe.Pointer(cSrc))
	defer C.free(unsafe.Pointer(cDst))

	err := C.xyris_encrypt_folder(s.ptr, C.CString(src), C.CString(dst), 0, nil, nil)
	return errorFromCode(err)
}

func (s *Session) DecryptFolder(src, dst string, cb ProgressCallback) error {
	cSrc := C.CString(src)
	cDst := C.CString(dst)
	defer C.free(unsafe.Pointer(cSrc))
	defer C.free(unsafe.Pointer(cDst))

	err := C.xyris_decrypt_folder(s.ptr, C.CString(src), C.CString(dst), 0, nil, nil)
	return errorFromCode(err)
}

func (s *Session) Cancel() {
	C.xyris_cancel_operation(s.ptr)
}

func (s *Session) ResetCancel() {
	C.xyris_reset_cancel(s.ptr)
}

func KeygenRSA(bits uint32, format, outPriv, outPub, passphrase string) error {
	cFormat := C.CString(format)
	cOutPriv := C.CString(outPriv)
	cOutPub := C.CString(outPub)
	defer C.free(unsafe.Pointer(cFormat))
	defer C.free(unsafe.Pointer(cOutPriv))
	defer C.free(unsafe.Pointer(cOutPub))

	var cPass *C.char
	if passphrase != "" {
		cPass = C.CString(passphrase)
		defer C.free(unsafe.Pointer(cPass))
	}

	err := C.xyris_keygen_rsa(C.uint(bits), cFormat, cOutPriv, cOutPub, cPass)
	return errorFromCode(err)
}

func IsEncryptedFile(path string) bool {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	return C.xyris_is_encrypted_file(cPath) == 1
}

func errorFromCode(code C.XyrisErrorCode) error {
	switch code {
	case C.XYRIS_SUCCESS:
		return nil
	case C.XYRIS_INVALID_ARGUMENT:
		return errors.New("invalid argument")
	case C.XYRIS_IO_ERROR:
		return errors.New("I/O error")
	case C.XYRIS_CRYPTO_ERROR:
		return errors.New("cryptographic error")
	case C.XYRIS_INVALID_PASSPHRASE:
		return errors.New("invalid passphrase")
	case C.XYRIS_INVALID_FORMAT:
		return errors.New("invalid file format")
	case C.XYRIS_NOT_INITIALIZED:
		return errors.New("session not initialized")
	case C.XYRIS_CANCELLED:
		return errors.New("operation cancelled")
	case C.XYRIS_KEY_PARSING_ERROR:
		return errors.New("key parsing error")
	case C.XYRIS_DATABASE_ERROR:
		return errors.New("database error")
	case C.XYRIS_NULL_POINTER:
		return errors.New("null pointer")
	case C.XYRIS_UTF8_ERROR:
		return errors.New("UTF-8 error")
	default:
		return errors.New("unknown error")
	}
}