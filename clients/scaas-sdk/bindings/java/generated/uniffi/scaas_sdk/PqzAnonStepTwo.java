package uniffi.scaas_sdk;

/**
 * Where an own hidden deposit's step 2 stands, at the app's call.
 */
public sealed interface PqzAnonStepTwo extends AutoCloseable {
  
    /**
     * the note is in the pool at a final block: nothing is owed
     */
  record Landed() implements PqzAnonStepTwo {
    
    @Override
    public void close() {
      // Nothing to destroy
    }
    
    
    

  }
  
  
    /**
     * not final yet: `op`, an operation of this install that is out, may land: follow it, or send it again by `resend`; none: whoever
     * sent it, it is at the head alone, and a reorganisation may still take it back
     */
  record Waits(
    java.lang.String op) implements PqzAnonStepTwo {
    
    @Override
    public void close() {
      
    AutoCloseableHelper.close(
        this.op);
    }
    
    
    

  }
  
    /**
     * to be sent
     */
  record Ready(
    uniffi.scaas_sdk.Prepared prepared) implements PqzAnonStepTwo {
    
    @Override
    public void close() {
      
    AutoCloseableHelper.close(
        this.prepared);
    }
    
    
    

  }
  

  
}

