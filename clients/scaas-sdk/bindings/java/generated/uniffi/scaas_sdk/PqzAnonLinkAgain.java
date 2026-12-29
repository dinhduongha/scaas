package uniffi.scaas_sdk;

/**
 * A landed link to be proved again.
 */
public sealed interface PqzAnonLinkAgain extends AutoCloseable {
  
    /**
     * the scan was not given the auditor's key at the recorded version yet: after a later one
     */
  record Waits() implements PqzAnonLinkAgain {
    
    @Override
    public void close() {
      // Nothing to destroy
    }
    
    
    

  }
  
  
    /**
     * shown, nothing proved
     */
  record Ready(
    uniffi.scaas_sdk.PqzAnonLinkReview review) implements PqzAnonLinkAgain {
    
    @Override
    public void close() {
      
    AutoCloseableHelper.close(
        this.review);
    }
    
    
    

  }
  

  
}

