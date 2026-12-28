package uniffi.scaas_sdk;

/**
 * The credits after the request's place, oldest first within each key version.
 */
public class PqzReceivedPage {
    private java.util.List<PqzReceived> credits;
    /**
     * the place the next call goes on from
     */
    private long keyVersion;
    private long handled;
    /**
     * the last credit of the last key version is among them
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

    public PqzReceivedPage(
        java.util.List<PqzReceived> credits, 
        long keyVersion, 
        long handled, 
        boolean complete, 
        long block, 
        java.util.List<java.lang.String> sources
    ) {
        
        this.credits = credits;
        
        this.keyVersion = keyVersion;
        
        this.handled = handled;
        
        this.complete = complete;
        
        this.block = block;
        
        this.sources = sources;
    }
    
    public java.util.List<PqzReceived> credits() {
        return this.credits;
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
    public void setCredits(java.util.List<PqzReceived> credits) {
        this.credits = credits;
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
        if (other instanceof PqzReceivedPage) {
            PqzReceivedPage t = (PqzReceivedPage) other;
            return (
              java.util.Objects.equals(credits, t.credits) && 
              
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
        result = 31 * result + java.util.Objects.hashCode(credits);
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.lang.Long.hashCode(handled);
        result = 31 * result + java.lang.Boolean.hashCode(complete);
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(sources);
        return result;
    }

    
    
    

}


