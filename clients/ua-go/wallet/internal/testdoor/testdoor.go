// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0

// Package testdoor opens ua-c's test-only library (zether-pool L3 controller call 25d: feature `vectors`, built apart in
// clients/ua-c/target/vectors) by dlopen, for the wallet package's tests of the pool rows that need a secret, fixed
// randomness or the test string. Imported by tests only (cgo is not allowed in _test.go files); the binding never loads that
// library (CheckBuild refuses it). Not part of the binding's API. UNAUDITED.
package testdoor

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

typedef uint64_t (*features_t)(void);
typedef const char *(*status_name_t)(int32_t);
typedef int32_t (*from_mnemonic_t)(const char *, const char *, void **);
typedef void (*free_t)(void *);
typedef int32_t (*pool_spend_t)(const void *, const uint8_t *, const uint8_t *, const uint8_t *, void **);
typedef int32_t (*call_t)(const void *, const void *, const char *, const char *, char *, size_t *);

static void *sym(void *lib, const char *name) { return dlsym(lib, name); }
static uint64_t features(void *f) { return ((features_t)f)(); }
static const char *status_name(void *f, int32_t s) { return ((status_name_t)f)(s); }
static int32_t from_mnemonic(void *f, const char *w, const char *p, void **out) { return ((from_mnemonic_t)f)(w, p, out); }
static void free_h(void *f, void *h) { ((free_t)f)(h); }
static int32_t pool_spend(void *f, const void *w, const uint8_t *ua, const uint8_t *c, const uint8_t *t, void **out) {
	return ((pool_spend_t)f)(w, ua, c, t, out);
}
static int32_t pqz_pool_spend(void *f, const void *w, const uint8_t *ua, void **out) {
	return ((int32_t (*)(const void *, const uint8_t *, void **))f)(w, ua, out);
}
static int32_t door(void *f, const void *w, const void *s, const char *cmd, const char *req, char *out, size_t *n) {
	return ((call_t)f)(w, s, cmd, req, out, n);
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

const errBuffer = 9

// Lib is the test-only library's calls: a wallet, and each pool's spend handle and test door (the PQZ pool's apart).
type Lib struct {
	features, statusName, fromMnemonic, walletFree, poolSpend, spendFree, call unsafe.Pointer
	pqzSpend, pqzSpendFree, pqzCall                                            unsafe.Pointer
}

// Open loads the library at path (RTLD_LOCAL: its symbols stay apart from the product library's).
func Open(path string) (*Lib, error) {
	p := C.CString(path)
	defer C.free(unsafe.Pointer(p))
	h := C.dlopen(p, C.RTLD_NOW|C.RTLD_LOCAL)
	if h == nil {
		return nil, errors.New("testdoor: " + C.GoString(C.dlerror()))
	}
	l := &Lib{}
	for _, s := range []struct {
		name string
		at   *unsafe.Pointer
	}{
		{"scaas_ua_features", &l.features},
		{"scaas_ua_status_name", &l.statusName},
		{"scaas_ua_wallet_from_mnemonic", &l.fromMnemonic},
		{"scaas_ua_wallet_free", &l.walletFree},
		{"scaas_ua_wallet_pool_spend", &l.poolSpend},
		{"scaas_ua_pool_spend_free", &l.spendFree},
		{"scaas_ua_vectors_pool_call", &l.call},
		{"scaas_ua_wallet_pqz_pool_spend", &l.pqzSpend},
		{"scaas_ua_pqz_pool_spend_free", &l.pqzSpendFree},
		{"scaas_ua_vectors_pqz_pool_call", &l.pqzCall},
	} {
		n := C.CString(s.name)
		*s.at = C.sym(h, n)
		C.free(unsafe.Pointer(n))
		if *s.at == nil {
			return nil, errors.New("testdoor: no " + s.name)
		}
	}
	return l, nil
}

// Features is the library's scaas_ua_features().
func (l *Lib) Features() uint64 { return uint64(C.features(l.features)) }

func (l *Lib) name(s C.int32_t) string { return C.GoString(C.status_name(l.statusName, s)) }

// Wallet is a wallet of the library from a mnemonic (freed by Free).
func (l *Lib) Wallet(words, passphrase string) (unsafe.Pointer, string) {
	w, p := C.CString(words), C.CString(passphrase)
	defer C.free(unsafe.Pointer(w))
	defer C.free(unsafe.Pointer(p))
	var out unsafe.Pointer
	if s := C.from_mnemonic(l.fromMnemonic, w, p, &out); s != 0 {
		return nil, l.name(s)
	}
	return out, ""
}

// FreeWallet and FreeSpend free a handle of the library.
func (l *Lib) FreeWallet(h unsafe.Pointer) { C.free_h(l.walletFree, h) }
func (l *Lib) FreeSpend(h unsafe.Pointer)  { C.free_h(l.spendFree, h) }

// Spend is a spend handle of the library's wallet w.
func (l *Lib) Spend(w unsafe.Pointer, ua, chainUID [32]byte, token [20]byte) (unsafe.Pointer, string) {
	var out unsafe.Pointer
	s := C.pool_spend(l.poolSpend, w, (*C.uint8_t)(&ua[0]), (*C.uint8_t)(&chainUID[0]), (*C.uint8_t)(&token[0]), &out)
	if s != 0 {
		return nil, l.name(s)
	}
	return out, ""
}

// Call is a test-door command on the wallet w and the spend handle s (each nil when the command reads none): (the status
// name, "" for ok; the JSON answer).
func (l *Lib) Call(w, s unsafe.Pointer, cmd, request string) (string, string) {
	return l.run(l.call, w, s, cmd, request)
}

// PqzSpend is a PQZ pool spend handle of the library's wallet w (freed by FreePqzSpend).
func (l *Lib) PqzSpend(w unsafe.Pointer, ua [32]byte) (unsafe.Pointer, string) {
	var out unsafe.Pointer
	if s := C.pqz_pool_spend(l.pqzSpend, w, (*C.uint8_t)(&ua[0]), &out); s != 0 {
		return nil, l.name(s)
	}
	return out, ""
}
func (l *Lib) FreePqzSpend(h unsafe.Pointer) { C.free_h(l.pqzSpendFree, h) }

// PqzCall is Call on the PQZ pool's test door.
func (l *Lib) PqzCall(w, s unsafe.Pointer, cmd, request string) (string, string) {
	return l.run(l.pqzCall, w, s, cmd, request)
}

func (l *Lib) run(door, w, s unsafe.Pointer, cmd, request string) (string, string) {
	c, r := C.CString(cmd), C.CString(request)
	defer C.free(unsafe.Pointer(c))
	defer C.free(unsafe.Pointer(r))
	n := C.size_t(1052672)
	buf := C.malloc(n)
	defer C.free(buf)
	st := C.door(door, w, s, c, r, (*C.char)(buf), &n)
	if st == errBuffer {
		buf2 := C.malloc(n)
		defer C.free(buf2)
		buf = buf2
		st = C.door(door, w, s, c, r, (*C.char)(buf), &n)
	}
	if st != 0 {
		return l.name(st), ""
	}
	return "", C.GoStringN((*C.char)(buf), C.int(n-1))
}
