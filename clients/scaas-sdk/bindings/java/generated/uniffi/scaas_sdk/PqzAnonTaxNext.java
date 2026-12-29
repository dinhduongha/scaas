package uniffi.scaas_sdk;

/**
 * Where a taxed payment stands, at the app's call.
 */
public sealed interface PqzAnonTaxNext extends AutoCloseable {
  
    /**
     * its next transaction, or why there is none now; nothing changed since the confirmation
     */
  record Owed(
    uniffi.scaas_sdk.PqzAnonOwed v1) implements PqzAnonTaxNext {
    
    @Override
    public void close() {
      
    AutoCloseableHelper.close(
        this.v1);
    }
    
    
    

  }
  
    /**
     * a value is not what was confirmed, or nothing kept says what was: shown, and nothing is built before
     * [`Confidential::pqz_anon_tax_pay`]
     */
  record Confirm(
    uniffi.scaas_sdk.PqzAnonTaxReview v1) implements PqzAnonTaxNext {
    
    @Override
    public void close() {
      
    AutoCloseableHelper.close(
        this.v1);
    }
    
    
    

  }
  

  
}

