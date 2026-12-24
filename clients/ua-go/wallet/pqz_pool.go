// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0

package wallet

/*
#include "scaas_ua.h"
*/
import "C"

import "unsafe"

// --- the PQZ pool (pqz-pool L3 Task 23, PQP-0115): ua-rs's PQZ pool command door through libscaas_ua_c, apart from the
// Zether pool's (wallet.go). One JSON command per call (PqzPoolCommands lists them with their doors and key handles); keys,
// signers and view-key bytes are never command fields. No cryptography here. UNAUDITED. ---

// PqzPoolSpend is the PQZ pool's spend handle of a UA, one for every chain and token: poolSeed stays in the wallet's store.
type PqzPoolSpend struct{ h handle }

// PqzPoolView is a viewing handle of the PQZ pool (Wallet.PqzPoolViewImport): no proving and no signing call.
type PqzPoolView struct{ h handle }

// PqzScopedKey is a PQZ key of an OFFCHAIN scope (Wallet.PqzScopedKey), the auditor's key poolLinkRead takes: the secret stays
// in the wallet's store.
type PqzScopedKey struct{ h handle }

func (s *PqzPoolSpend) hd() *handle { return &s.h }
func (v *PqzPoolView) hd() *handle  { return &v.h }
func (k *PqzScopedKey) hd() *handle { return &k.h }

// Close frees the handle (once; the finalizer does it otherwise).
func (s *PqzPoolSpend) Close() { s.h.Close() }
func (v *PqzPoolView) Close()  { v.h.Close() }
func (k *PqzScopedKey) Close() { k.h.Close() }

// PqzPoolHandles are the handles a PQZ pool command may use (nil: none): Signers the keys its `by` names by position.
type PqzPoolHandles struct {
	Signers       []*Key
	UAKey         *Key
	PqzKey        *PqzKey
	AuditorKey    *PqzScopedKey
	PaymentKemKey *PaymentKemKey
}

// PqzPoolViewKeyMax is a view key's export buffer (SCAAS_UA_PQZ_POOL_VIEW_KEY_MAX).
const PqzPoolViewKeyMax = int(C.SCAAS_UA_PQZ_POOL_VIEW_KEY_MAX)

// PqzPoolCommands is the PQZ pool's command list (JSON [{name, doors, keys, fields}]).
func PqzPoolCommands() (string, error) {
	if err := Load(); err != nil {
		return "", err
	}
	return outStr(1<<16, func(o unsafe.Pointer, n *C.size_t) C.ScaasUaStatus {
		return C.scaas_ua_pqz_pool_commands((*C.char)(o), n)
	})
}

func pqzPoolRun(lead *handle, cmd, request string, h *PqzPoolHandles,
	f func(lead unsafe.Pointer, cmd, req *C.char, hc *C.ScaasUaPqzPoolHandles, o *C.char, n *C.size_t) C.ScaasUaStatus) (string, error) {
	if err := Load(); err != nil {
		return "", err
	}
	if h == nil {
		h = &PqzPoolHandles{}
	}
	hs := []*handle{lead, nil, nil, nil, nil}
	if h.UAKey != nil {
		hs[1] = &h.UAKey.h
	}
	if h.PqzKey != nil {
		hs[2] = &h.PqzKey.h
	}
	if h.AuditorKey != nil {
		hs[3] = &h.AuditorKey.h
	}
	if h.PaymentKemKey != nil {
		hs[4] = &h.PaymentKemKey.h
	}
	var a args
	defer a.done()
	return doorRun(hs, h.Signers, PqzOutMax, func(ps []unsafe.Pointer, signers **C.ScaasUaKey, n C.size_t, o *C.char, on *C.size_t) C.ScaasUaStatus {
		hc := C.ScaasUaPqzPoolHandles{signers: signers, n_signers: n, ua_key: kp(ps[1]), pqz_key: qkp(ps[2]),
			auditor_key: (*C.ScaasUaPqzScopedKey)(ps[3]), payment_kem_key: (*C.ScaasUaPaymentKemKey)(ps[4])}
		return f(ps[0], a.str(cmd), a.str(request), &hc, o, on)
	})
}

// PqzPoolCall is a free PQZ pool command (door 1) on request (named fields): its JSON answer.
func PqzPoolCall(cmd, request string, h *PqzPoolHandles) (string, error) {
	return pqzPoolRun(nil, cmd, request, h, func(_ unsafe.Pointer, c, r *C.char, hc *C.ScaasUaPqzPoolHandles, o *C.char, n *C.size_t) C.ScaasUaStatus {
		return C.scaas_ua_pqz_pool_call(c, r, hc, o, n)
	})
}

// PqzPoolSpend is the PQZ pool's spend handle of ua.
func (w *Wallet) PqzPoolSpend(ua [32]byte) (*PqzPoolSpend, error) {
	var s *C.ScaasUaPqzPoolSpend
	if err := w.h.use(func(p unsafe.Pointer) error {
		return call(func() C.ScaasUaStatus { return C.scaas_ua_wallet_pqz_pool_spend(wp(p), (*C.uint8_t)(&ua[0]), &s) })
	}); err != nil {
		return nil, err
	}
	return track(&PqzPoolSpend{h: handle{p: unsafe.Pointer(s), free: func(p unsafe.Pointer) {
		C.scaas_ua_pqz_pool_spend_free((*C.ScaasUaPqzPoolSpend)(p))
	}}}), nil
}

// PqzScopedKey is the PQZ key of an OFFCHAIN scope: the holder ua of kind (an msig's is refused) on chainUID, of token or (nil) shared by the chain's
// tokens, at key version.
func (w *Wallet) PqzScopedKey(account, index uint32, ua [32]byte, kind uint16, chainUID [32]byte, token *[20]byte, version uint64) (*PqzScopedKey, error) {
	var k *C.ScaasUaPqzScopedKey
	if err := w.h.use(func(p unsafe.Pointer) error {
		return call(func() C.ScaasUaStatus {
			var t *C.uint8_t
			if token != nil {
				t = (*C.uint8_t)(&token[0])
			}
			return C.scaas_ua_wallet_pqz_scoped_key(wp(p), C.uint32_t(account), C.uint32_t(index), (*C.uint8_t)(&ua[0]),
				C.uint16_t(kind), (*C.uint8_t)(&chainUID[0]), t, C.uint64_t(version), &k)
		})
	}); err != nil {
		return nil, err
	}
	return track(&PqzScopedKey{h: handle{p: unsafe.Pointer(k), free: func(p unsafe.Pointer) {
		C.scaas_ua_pqz_scoped_key_free((*C.ScaasUaPqzScopedKey)(p))
	}}}), nil
}

// PublicKey is the scoped key's pk (the set's pkLen bytes).
func (k *PqzScopedKey) PublicKey() (r []byte, err error) {
	err = k.h.use(func(p unsafe.Pointer) error {
		r, err = out(32<<10, func(o unsafe.Pointer, n *C.size_t) C.ScaasUaStatus {
			return C.scaas_ua_pqz_scoped_key_public((*C.ScaasUaPqzScopedKey)(p), (*C.uint8_t)(o), n)
		})
		return err
	})
	return
}

// Call is a spend command (door 2): its JSON answer.
func (s *PqzPoolSpend) Call(cmd, request string, h *PqzPoolHandles) (string, error) {
	return pqzPoolRun(&s.h, cmd, request, h, func(l unsafe.Pointer, c, r *C.char, hc *C.ScaasUaPqzPoolHandles, o *C.char, n *C.size_t) C.ScaasUaStatus {
		return C.scaas_ua_pqz_pool_spend_call((*C.ScaasUaPqzPoolSpend)(l), c, r, hc, o, n)
	})
}

// Call is a viewing command (doors 4 and 8, as the handle's tier allows): its JSON answer.
func (v *PqzPoolView) Call(cmd, request string, h *PqzPoolHandles) (string, error) {
	return pqzPoolRun(&v.h, cmd, request, h, func(l unsafe.Pointer, c, r *C.char, hc *C.ScaasUaPqzPoolHandles, o *C.char, n *C.size_t) C.ScaasUaStatus {
		return C.scaas_ua_pqz_pool_view_call((*C.ScaasUaPqzPoolView)(l), c, r, hc, o, n)
	})
}

// ViewKeyExport is a view key's bytes (poolViewKeyExport's fields, confirmed the terms Call showed): the caller wipes them.
func (s *PqzPoolSpend) ViewKeyExport(request string) ([]byte, error) {
	return viewKeyMax(&s.h, request, PqzPoolViewKeyMax, func(p unsafe.Pointer, r *C.char, o *C.uint8_t, n *C.size_t) C.ScaasUaStatus {
		return C.scaas_ua_pqz_pool_spend_view_key_export((*C.ScaasUaPqzPoolSpend)(p), r, o, n)
	})
}

// ViewKeyExport is a view key below this handle's tier, as PqzPoolSpend.ViewKeyExport.
func (v *PqzPoolView) ViewKeyExport(request string) ([]byte, error) {
	return viewKeyMax(&v.h, request, PqzPoolViewKeyMax, func(p unsafe.Pointer, r *C.char, o *C.uint8_t, n *C.size_t) C.ScaasUaStatus {
		return C.scaas_ua_pqz_pool_view_view_key_export((*C.ScaasUaPqzPoolView)(p), r, o, n)
	})
}

// PqzPoolViewImport imports a PQZ pool view key: key its bytes (a secret the caller wipes; never in the JSON) and request
// {ua, chainUid, records, readsAgreed}; the viewing handle and the import's JSON answer.
func (w *Wallet) PqzPoolViewImport(key []byte, request string) (*PqzPoolView, string, error) {
	var a args
	defer a.done()
	var v *C.ScaasUaPqzPoolView
	buf := make([]byte, PqzOutMax)
	n := C.size_t(PqzOutMax)
	if err := w.h.use(func(p unsafe.Pointer) error {
		return call(func() C.ScaasUaStatus {
			return C.scaas_ua_pqz_pool_view_import(wp(p), u8(key), C.size_t(len(key)), a.str(request), &v, (*C.char)(unsafe.Pointer(&buf[0])), &n)
		})
	}); err != nil {
		return nil, "", err
	}
	pv := track(&PqzPoolView{h: handle{p: unsafe.Pointer(v), free: func(p unsafe.Pointer) {
		C.scaas_ua_pqz_pool_view_free((*C.ScaasUaPqzPoolView)(p))
	}}})
	return pv, string(buf[:n-1]), nil
}
