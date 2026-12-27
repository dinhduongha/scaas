package uniffi.scaas_sdk;


/**
 * What is known of an operation in flight (spec §13.5): none of it ends the operation.
 */

public enum InFlight {
    /**
     * signed and written, not sent yet
     */
  SIGNED,
    /**
     * a gateway queued it
     */
  QUEUED,
    /**
     * every gateway it went to refused it or could not be reached (one node's `dead` covers its own sends only)
     */
  GIVEN_UP_BY_EVERY_NODE,
    /**
     * the self-relay transaction was accepted by an endpoint
     */
  SENT,
    /**
     * no endpoint accepted the self-relay transaction (`BroadcastRejected`, an outcome, never final)
     */
  BROADCAST_REJECTED,
    /**
     * the self-relay transaction is in a block, not final, or final and successful while the event is not read yet
     */
  TX_INCLUDED,
    /**
     * the self-relay transaction is final and failed: the signed operation may still land by another relayer
     */
  TX_FINAL_FAILED,
    /**
     * the self-relay transaction was replaced
     */
  TX_REPLACED,
    /**
     * the signed operation's simulation from the payer reverted, failed or needed more gas than the confirmed quote: not sent
     * by this SDK (owner 2026-11-19, ruling A). It is signed and may still land by another relayer until its nonce is spent or
     * `validUntil` passes; `resend` tries again, a cancel of the lane's nonce ends it.
     */
  SIM_REFUSED,
    /**
     * imported with a profile (user-profiles spec §10.1, CLI-UPR-0018): its stored state only, never read on the chain or sent
     * until the user's word, `Op::follow_imported`
     */
  IMPORTED,
    /**
     * an `OFFCHAIN` PQZ debit signed and written ahead whose verdict is not attached (refused or unreachable, or the payer's
     * transaction refused at the attach: `Op::refusal` names why; core-l0 G-1): nothing has left the SDK; `resume` or
     * `resend` asks again, `Op::drop_unsent` ends it
     */
  VERDICT_PENDING,
    /**
     * an `OFFCHAIN` PQZ operation whose verdict request carries its own signature (the review's `commitment` `at-request`), written
     * ahead before that request left, no verdict attached yet: a verifier or a reader of a store may land it, so nothing drops it and
     * it holds its nonce until a chain fact; `resume` or `resend` asks on
     */
  VERDICT_COMMITTED;

  
  
  

}


