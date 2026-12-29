package uniffi.scaas_sdk;

/**
 * An SDK event (appended only).
 */
public sealed interface Event {
  
  record SeedUnlocked(
    java.lang.String seed) implements Event {
    
    
    

  }
  
  record SeedLocked(
    java.lang.String seed) implements Event {
    
    
    

  }
  
  record KeystoreChanged(
    java.lang.Long rev) implements Event {
    
    
    

  }
  
  record KeystoreMismatch(
    java.lang.String seed) implements Event {
    
    
    

  }
  
  record KeystoreRollback() implements Event {
    
    
    

  }
  
  
  record HiddenOpsAbandoned(
    java.lang.Integer count) implements Event {
    
    
    

  }
  
    /**
     * The subscriber's queue overflowed: `missed` events were dropped for it
     */
  record Lagged(
    java.lang.Long missed) implements Event {
    
    
    

  }
  
    /**
     * An operation's state changed (spec §13.4, §13.5): every send result after `submit` arrives here, never as its error.
     */
  record OpState(
    java.lang.String op, 
    uniffi.scaas_sdk.OpState state) implements Event {
    
    
    

  }
  
    /**
     * A watched token's balance moved at the chain profile's final block (spec §14).
     */
  record BalanceChanged(
    java.lang.String account, 
    java.lang.String chain, 
    java.lang.String token) implements Event {
    
    
    

  }
  
    /**
     * A watched account's new history items (spec §8.4), newest first.
     */
  record HistoryAdded(
    java.lang.String account, 
    java.lang.String chain, 
    java.util.List<uniffi.scaas_sdk.HistoryItem> items) implements Event {
    
    
    

  }
  
    /**
     * A scan at a final block found a change of a received note of the pool of `token` (ZAP-0078): `note` by its leaf
     * position, which its `Debug` leaves out (CLI-SDK-0002). Ids and public data alone; none for a hidden set, nor for a delivery that is no note of the account. A
     * scan that reads the pool again from its first record repeats the events of what it finds.
     */
  record ZetherAnonNoteChanged(
    java.lang.String account, 
    java.lang.String chain, 
    java.lang.String token, 
    uniffi.scaas_sdk.ZetherAnonNoteRef note, 
    uniffi.scaas_sdk.ZetherAnonNoteChange change) implements Event {
    
    
    

  }
  
    /**
     * A scan at a final block found a change of a received note of the PQZ pool of `token` (PQP-0117): `note` its identity.
     * Ids and public data alone; none for a hidden set, nor for a delivery that is no note of the account.
     */
  record PqzAnonNoteChanged(
    java.lang.String account, 
    java.lang.String chain, 
    java.lang.String token, 
    uniffi.scaas_sdk.PqzAnonNoteId note, 
    uniffi.scaas_sdk.PqzAnonNoteChange change) implements Event {
    
    
    

  }
  
    /**
     * Another process changed `sdk.state` (R17): its `rev` now.
     */
  record StateChanged(
    java.lang.Long rev) implements Event {
    
    
    

  }
  
    /**
     * user-profiles spec §6, §7.2, §11: an index row or name hint that differs from the profile's envelope; an item, a
     * manifest, an envelope or a generation below its manifest or anchor; an item its manifest lists but whose file is
     * missing. No field: no id, name or path.
     */
  record ProfileIndexMismatch() implements Event {
    
    
    

  }
  
  
  record ProfileRollback() implements Event {
    
    
    

  }
  
  
  record ProfileDamaged() implements Event {
    
    
    

  }
  
  
    /**
     * A keychain item the user profile no longer uses (a platform key dropped by a re-seal) could not be removed; the next
     * protected open removes it (review A-7, plan W7). No field.
     */
  record ProfileKeychainStale() implements Event {
    
    
    

  }
  
  

  
}

