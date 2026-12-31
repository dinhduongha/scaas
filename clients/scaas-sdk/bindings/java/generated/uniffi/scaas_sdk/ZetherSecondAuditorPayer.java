package uniffi.scaas_sdk;

/**
 * The payer of a payment from a balance, and its send counter then.
 */
public class ZetherSecondAuditorPayer {
    private java.lang.String ua;
    private long sendCounter;

    public ZetherSecondAuditorPayer(
        java.lang.String ua, 
        long sendCounter
    ) {
        
        this.ua = ua;
        
        this.sendCounter = sendCounter;
    }
    
    public java.lang.String ua() {
        return this.ua;
    }
    
    public long sendCounter() {
        return this.sendCounter;
    }
    public void setUa(java.lang.String ua) {
        this.ua = ua;
    }
    public void setSendCounter(long sendCounter) {
        this.sendCounter = sendCounter;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherSecondAuditorPayer) {
            ZetherSecondAuditorPayer t = (ZetherSecondAuditorPayer) other;
            return (
              java.util.Objects.equals(ua, t.ua) && 
              
              sendCounter == t.sendCounter
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(ua);
        result = 31 * result + java.lang.Long.hashCode(sendCounter);
        return result;
    }

    
    
    

}


