package uniffi.scaas_sdk;

/**
 * The credits after `handled`, oldest first.
 */
public class ZetherReceivedPage {
    private java.util.List<ZetherReceived> credits;
    /**
     * what the next call takes as `handled`
     */
    private long handled;
    /**
     * the account's last credit is among them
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

    public ZetherReceivedPage(
        java.util.List<ZetherReceived> credits, 
        long handled, 
        boolean complete, 
        long block, 
        java.util.List<java.lang.String> sources
    ) {
        
        this.credits = credits;
        
        this.handled = handled;
        
        this.complete = complete;
        
        this.block = block;
        
        this.sources = sources;
    }
    
    public java.util.List<ZetherReceived> credits() {
        return this.credits;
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
    public void setCredits(java.util.List<ZetherReceived> credits) {
        this.credits = credits;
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
        if (other instanceof ZetherReceivedPage) {
            ZetherReceivedPage t = (ZetherReceivedPage) other;
            return (
              java.util.Objects.equals(credits, t.credits) && 
              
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
        result = 31 * result + java.lang.Long.hashCode(handled);
        result = 31 * result + java.lang.Boolean.hashCode(complete);
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(sources);
        return result;
    }

    
    
    

}


