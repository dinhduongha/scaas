// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Test-only target for the relay-fee executor (T16 fix 1): it acknowledges the call like a served SCaaS entry, then,
// unless the call's first 32 bits are 1, fails its action phase (a message it cannot pay for, mode 0). A failed action
// phase sends no message at all, the ack included, and does not bounce. The probe (0x5b0a1d32) is refused.
// Ported 1:1 from legacy/tact/tests/contracts/actfail.tact.
tolk 1.5

import "../../contracts/common"

struct ActFail {
    counter: uint32
}

fun onInternalMessage(in: InMessage) {
    if (in.body.isEmpty()) {
        return;
    }
    val op = in.body.preloadUint(32);
    assert (op != 0x5b0a1d32) throw 99;
    var s = ActFail.fromCell(contract.getData());
    s.counter += 1;
    contract.setData(s.toCell());
    relayAck(in.senderAddress, in.body.preloadRef().hash());
    if (op != 1) {
        createMessage({ bounce: BounceMode.NoBounce, value: grams("1000"), dest: in.senderAddress }).send(SEND_MODE_REGULAR);
    }
}

get fun counter(): int {
    return ActFail.fromCell(contract.getData()).counter;
}

/// `configParam` of common.tolk (NULL-C1 / NULL-R1): a param that must exist and does not fails with E_NULL.
get fun config_param_bits(n: int): int {
    return configParam(n).remainingBitsCount();
}
