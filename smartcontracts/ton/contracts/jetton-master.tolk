// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// SCaaS jetton master (TEP-74). Ported 1:1 from legacy/tact/contracts/jetton.tact (`ScaasJettonMaster`).
// The wallet code is stored in the master's data (Tolk has no `initOf`; controller call D1): `get_jetton_data`
// returns it, as TEP-74 asks, and every wallet the master deploys runs it.
tolk 1.5

import "common"

struct MasterStorage {
    admin: address
    totalSupply: coins
    content: cell
    walletCode: cell
}

fun MasterStorage.load() {
    return MasterStorage.fromCell(contract.getData());
}

fun MasterStorage.save(self) {
    contract.setData(self.toCell());
}

/// StateInit of `owner`'s wallet for this master.
fun MasterStorage.walletOf(self, owner: address): AutoDeployAddress {
    return { stateInit: { code: self.walletCode, data: walletData(owner, contract.getAddress()) } };
}

struct JettonData {
    totalSupply: int
    mintable: bool
    adminAddress: address
    jettonContent: cell
    jettonWalletCode: cell
}

type MasterMessage = Mint | JettonBurnNotification | ProvideWalletAddress

fun onInternalMessage(in: InMessage) {
    val msg = MasterMessage.fromSlice(in.body, { throwIfOpcodeDoesNotMatch: E_NO_RECEIVER });
    var st = MasterStorage.load();
    match (msg) {
        Mint => {
            assert (in.senderAddress == st.admin) throw E_SENDER;
            st.totalSupply += msg.amount;
            st.save();
            createMessage({
                bounce: BounceMode.Only256BitsOfBody,
                value: 0,
                dest: st.walletOf(msg.to),
                body: JettonTransferInternal {
                    queryId: msg.queryId,
                    amount: msg.amount,
                    sender: contract.getAddress(),
                    responseDestination: msg.responseDestination,
                    forwardTonAmount: 0,
                    forwardPayload: emptyForwardPayload(),
                },
            }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
        JettonBurnNotification => {
            assert (in.senderAddress == st.walletOf(msg.sender).calculateAddress()) throw E_SENDER;
            st.totalSupply -= msg.amount;
            st.save();
            val response = msg.responseDestination;
            if (response != null) { // NULL-M1: no response address, no excess
                sendExcesses(response, msg.queryId, SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE | SEND_MODE_IGNORE_ERRORS);
            }
        }
        ProvideWalletAddress => {
            val owner: cell? = msg.includeAddress ? beginCell().storeAddress(msg.ownerAddress).endCell() : null;
            createMessage({
                bounce: BounceMode.NoBounce,
                value: 0,
                dest: in.senderAddress,
                body: TakeWalletAddress {
                    queryId: msg.queryId,
                    walletAddress: st.walletOf(msg.ownerAddress).calculateAddress(),
                    ownerAddress: owner,
                },
            }).send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
        }
    }
}

/// A mint our new wallet refused: the supply it would have added is taken back (256-bit bounce: op, queryId, amount).
fun onBouncedMessage(in: InMessageBounced) {
    var b = in.bouncedBody;
    b.skipBouncedPrefix();
    if (b.loadUint(32) != 0x178d4519) {
        return;
    }
    b.skipBits(64);
    val amount = b.loadCoins();
    var st = MasterStorage.load();
    st.totalSupply -= amount;
    st.save();
}

get fun get_jetton_data(): JettonData {
    val st = MasterStorage.load();
    return {
        totalSupply: st.totalSupply,
        mintable: true,
        adminAddress: st.admin,
        jettonContent: st.content,
        jettonWalletCode: st.walletCode,
    };
}

get fun get_wallet_address(owner: address): address {
    return MasterStorage.load().walletOf(owner).calculateAddress();
}
