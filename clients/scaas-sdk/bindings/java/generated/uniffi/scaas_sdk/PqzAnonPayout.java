package uniffi.scaas_sdk;

/**
 * Where a withdraw pays.
 */
public sealed interface PqzAnonPayout {
  
    /**
     * `amount` to the public balance of the recipient, `0x` + 64 hex
     */
  record Public(
    java.lang.String recipient) implements PqzAnonPayout {
    
    
    

  }
  
    /**
     * a hidden credit of the payee's PQZ account, by its payment request with a payout-key bundle (PQP-0092), as JSON text
     */
  record Hidden(
    java.lang.String request) implements PqzAnonPayout {
    
    
    

  }
  

  
}

