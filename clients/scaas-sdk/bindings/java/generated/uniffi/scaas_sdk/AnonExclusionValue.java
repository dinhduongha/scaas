package uniffi.scaas_sdk;

/**
 * An exclusion as the holder confirms it, as `AnonExclusion`.
 */
public sealed interface AnonExclusionValue extends AutoCloseable {
  
    /**
     * the holder's own transaction: `Wallet::submit_native_send` of `quote`, once `review` is confirmed
     */
  record Direct(
    java.util.List<uniffi.scaas_sdk.ReviewField> review, 
    uniffi.scaas_sdk.NativeQuote quote) implements AnonExclusionValue {
    
    @Override
    public void close() {
      
    AutoCloseableHelper.close(
        this.review, 
        this.quote);
    }
    
    
    

  }
  
    /**
     * the router's entry: `Op::quote` and `Op::submit`
     */
  record Router(
    uniffi.scaas_sdk.Prepared v1) implements AnonExclusionValue {
    
    @Override
    public void close() {
      
    AutoCloseableHelper.close(
        this.v1);
    }
    
    
    

  }
  

  
}

