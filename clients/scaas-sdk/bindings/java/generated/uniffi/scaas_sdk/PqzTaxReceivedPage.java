package uniffi.scaas_sdk;

/**
 * The taxed payments to a seller among the credits of one call ([`super::Confidential::pqz_received`]'s place and bound).
 */
public class PqzTaxReceivedPage {
    private java.util.List<TaxReceived> received;
    /**
     * the place the next call goes on from
     */
    private long keyVersion;
    private long handled;
    /**
     * the last credit of the last key version was looked at
     */
    private boolean complete;
    /**
     * the final block they were read at
     */
    private long block;
    /**
     * the nodes that served the read, each by its digest
     */
    private java.util.List<java.lang.String> sources;

    public PqzTaxReceivedPage(
        java.util.List<TaxReceived> received, 
        long keyVersion, 
        long handled, 
        boolean complete, 
        long block, 
        java.util.List<java.lang.String> sources
    ) {
        
        this.received = received;
        
        this.keyVersion = keyVersion;
        
        this.handled = handled;
        
        this.complete = complete;
        
        this.block = block;
        
        this.sources = sources;
    }
    
    public java.util.List<TaxReceived> received() {
        return this.received;
    }
    
    public long keyVersion() {
        return this.keyVersion;
    }
    
    public long handled() {
        return this.handled;
    }
    
    public boolean complete() {
        return this.complete;
    }
    
    public long block() {
        return this.block;
    }
    
    public java.util.List<java.lang.String> sources() {
        return this.sources;
    }
    public void setReceived(java.util.List<TaxReceived> received) {
        this.received = received;
    }
    public void setKeyVersion(long keyVersion) {
        this.keyVersion = keyVersion;
    }
    public void setHandled(long handled) {
        this.handled = handled;
    }
    public void setComplete(boolean complete) {
        this.complete = complete;
    }
    public void setBlock(long block) {
        this.block = block;
    }
    public void setSources(java.util.List<java.lang.String> sources) {
        this.sources = sources;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxReceivedPage) {
            PqzTaxReceivedPage t = (PqzTaxReceivedPage) other;
            return (
              java.util.Objects.equals(received, t.received) && 
              
              keyVersion == t.keyVersion && 
              
              handled == t.handled && 
              
              complete == t.complete && 
              
              block == t.block && 
              
              java.util.Objects.equals(sources, t.sources)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(received);
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.lang.Long.hashCode(handled);
        result = 31 * result + java.lang.Boolean.hashCode(complete);
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(sources);
        return result;
    }

    
    
    

}


