package uniffi.scaas_sdk;

/**
 * A pool amount as `ua-rs` recovered it (ZAP-0078 "Display states"): known, `unknown` (the handle lacks it), `above
 * bound` (a discrete log above the device's bound) or `unverified` (a `wMemo` amount on a line of unknown value, or a part of a taxed
 * payment's total, [`ZetherAnonTaxDetail`]).
 */
public sealed interface ZetherAnonAmount {
  
  record Value(
    java.lang.String amount) implements ZetherAnonAmount {
    
    
    

  }
  
  record Unknown() implements ZetherAnonAmount {
    
    
    

  }
  
  
  record AboveBound() implements ZetherAnonAmount {
    
    
    

  }
  
  
  record Unverified(
    java.lang.String amount) implements ZetherAnonAmount {
    
    
    

  }
  

  
}

