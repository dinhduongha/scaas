package uniffi.scaas_sdk;

/**
 * Where what a spend owes stands, at the app's call.
 */
public sealed interface PqzAnonOwed extends AutoCloseable {
  
    /**
     * nothing is owed: the spend's payout and its link are on the chain, by the last scan
     */
  record Landed() implements PqzAnonOwed {
    
    @Override
    public void close() {
      // Nothing to destroy
    }
    
    
    

  }
  
  
    /**
     * no scan holds, by the present list and policy, what it is built from: after the next one
     */
  record Waits() implements PqzAnonOwed {
    
    @Override
    public void close() {
      // Nothing to destroy
    }
    
    
    

  }
  
  
    /**
     * the fee fixed by the first spend is below every relayer's quote
     */
  record FeeBelowEveryQuote(
    java.util.List<uniffi.scaas_sdk.PqzAnonOwedExit> exits) implements PqzAnonOwed {
    
    @Override
    public void close() {
      
    AutoCloseableHelper.close(
        this.exits);
    }
    
    
    

  }
  
    /**
     * to be sent
     */
  record Ready(
    uniffi.scaas_sdk.Prepared prepared) implements PqzAnonOwed {
    
    @Override
    public void close() {
      
    AutoCloseableHelper.close(
        this.prepared);
    }
    
    
    

  }
  

  
}

