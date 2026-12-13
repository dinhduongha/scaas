package uniffi.scaas_sdk;

/**
 * How a protected profile opens (spec §11): its passphrase, typed, or its platform wrap through the configured
 * authenticator's platform secret (plan W3b, spec §7.6).
 */
public sealed interface ProfileUnlock extends AutoCloseable {
  
  record Passphrase(
    uniffi.scaas_sdk.SecretBytes v1) implements ProfileUnlock {
    
    @Override
    public void close() {
      
    AutoCloseableHelper.close(
        this.v1);
    }
    
    
    

  }
  
  record Platform() implements ProfileUnlock {
    
    @Override
    public void close() {
      // Nothing to destroy
    }
    
    
    

  }
  
  

  
}

