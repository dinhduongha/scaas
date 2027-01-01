package uniffi.scaas_sdk;

/**
 * The entries from `from` to `next`, each payment once: two entries are two payments, whatever reference they carry.
 */
public class ZetherSecondAuditorList {
    private java.lang.String chainUid;
    private java.lang.String token;
    private java.util.List<ZetherSecondAuditorEntry> entries;
    /**
     * positions whose reference names no entry of this list at this position: told, never counted
     */
    private long[] refused;
    /**
     * what the next call takes as `from`
     */
    private long next;
    private boolean complete;
    /**
     * the final block all of it was read at, and the nodes that served it
     */
    private long block;
    private java.lang.String blockHash;
    private java.util.List<java.lang.String> sources;

    public ZetherSecondAuditorList(
        java.lang.String chainUid, 
        java.lang.String token, 
        java.util.List<ZetherSecondAuditorEntry> entries, 
        long[] refused, 
        long next, 
        boolean complete, 
        long block, 
        java.lang.String blockHash, 
        java.util.List<java.lang.String> sources
    ) {
        
        this.chainUid = chainUid;
        
        this.token = token;
        
        this.entries = entries;
        
        this.refused = refused;
        
        this.next = next;
        
        this.complete = complete;
        
        this.block = block;
        
        this.blockHash = blockHash;
        
        this.sources = sources;
    }
    
    public java.lang.String chainUid() {
        return this.chainUid;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.util.List<ZetherSecondAuditorEntry> entries() {
        return this.entries;
    }
    
    public long[] refused() {
        return this.refused;
    }
    
    public long next() {
        return this.next;
    }
    
    public boolean complete() {
        return this.complete;
    }
    
    public long block() {
        return this.block;
    }
    
    public java.lang.String blockHash() {
        return this.blockHash;
    }
    
    public java.util.List<java.lang.String> sources() {
        return this.sources;
    }
    public void setChainUid(java.lang.String chainUid) {
        this.chainUid = chainUid;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setEntries(java.util.List<ZetherSecondAuditorEntry> entries) {
        this.entries = entries;
    }
    public void setRefused(long[] refused) {
        this.refused = refused;
    }
    public void setNext(long next) {
        this.next = next;
    }
    public void setComplete(boolean complete) {
        this.complete = complete;
    }
    public void setBlock(long block) {
        this.block = block;
    }
    public void setBlockHash(java.lang.String blockHash) {
        this.blockHash = blockHash;
    }
    public void setSources(java.util.List<java.lang.String> sources) {
        this.sources = sources;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherSecondAuditorList) {
            ZetherSecondAuditorList t = (ZetherSecondAuditorList) other;
            return (
              java.util.Objects.equals(chainUid, t.chainUid) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(entries, t.entries) && 
              
              java.util.Objects.equals(refused, t.refused) && 
              
              next == t.next && 
              
              complete == t.complete && 
              
              block == t.block && 
              
              java.util.Objects.equals(blockHash, t.blockHash) && 
              
              java.util.Objects.equals(sources, t.sources)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chainUid);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(entries);
        result = 31 * result + java.util.Objects.hashCode(refused);
        result = 31 * result + java.lang.Long.hashCode(next);
        result = 31 * result + java.lang.Boolean.hashCode(complete);
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(blockHash);
        result = 31 * result + java.util.Objects.hashCode(sources);
        return result;
    }

    
    
    

}


