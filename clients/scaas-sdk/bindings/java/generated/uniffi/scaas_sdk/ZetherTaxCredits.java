package uniffi.scaas_sdk;

/**
 * The taxed credits between `handled` and the last one read.
 */
public class ZetherTaxCredits {
    private java.util.List<ZetherTaxReceived> credits;
    /**
     * credits whose words do not hold together, or that are above the bound: named, never a value
     */
    private long[] refused;
    /**
     * what the next call takes as `handled`
     */
    private long handled;
    /**
     * the account's last credit is among them
     */
    private boolean complete;

    public ZetherTaxCredits(
        java.util.List<ZetherTaxReceived> credits, 
        long[] refused, 
        long handled, 
        boolean complete
    ) {
        
        this.credits = credits;
        
        this.refused = refused;
        
        this.handled = handled;
        
        this.complete = complete;
    }
    
    public java.util.List<ZetherTaxReceived> credits() {
        return this.credits;
    }
    
    public long[] refused() {
        return this.refused;
    }
    
    public long handled() {
        return this.handled;
    }
    
    public boolean complete() {
        return this.complete;
    }
    public void setCredits(java.util.List<ZetherTaxReceived> credits) {
        this.credits = credits;
    }
    public void setRefused(long[] refused) {
        this.refused = refused;
    }
    public void setHandled(long handled) {
        this.handled = handled;
    }
    public void setComplete(boolean complete) {
        this.complete = complete;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxCredits) {
            ZetherTaxCredits t = (ZetherTaxCredits) other;
            return (
              java.util.Objects.equals(credits, t.credits) && 
              
              java.util.Objects.equals(refused, t.refused) && 
              
              handled == t.handled && 
              
              complete == t.complete
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(credits);
        result = 31 * result + java.util.Objects.hashCode(refused);
        result = 31 * result + java.lang.Long.hashCode(handled);
        result = 31 * result + java.lang.Boolean.hashCode(complete);
        return result;
    }

    
    
    

}


