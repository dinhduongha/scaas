package uniffi.scaas_sdk;

/**
 * Where an entry was read (SAU-0077).
 */
public class ZetherSecondAuditorPlace {
    private java.lang.String chain;
    private java.lang.String chainUid;
    private java.lang.String token;
    /**
     * `true`, a payout of the pool: the chain and the token are where this SDK read it, and nothing in the entry names them.
     * `false`: the entry's reference holds them. No statement to anyone else either way: that is the disclosure
     */
    private boolean ofTheRead;
    private java.lang.String entryRef;
    /**
     * the block the payment landed in
     */
    private long landedBlock;
    /**
     * the final block all of it was read at, and the nodes that served it
     */
    private long block;
    private java.lang.String blockHash;
    private java.util.List<java.lang.String> sources;

    public ZetherSecondAuditorPlace(
        java.lang.String chain, 
        java.lang.String chainUid, 
        java.lang.String token, 
        boolean ofTheRead, 
        java.lang.String entryRef, 
        long landedBlock, 
        long block, 
        java.lang.String blockHash, 
        java.util.List<java.lang.String> sources
    ) {
        
        this.chain = chain;
        
        this.chainUid = chainUid;
        
        this.token = token;
        
        this.ofTheRead = ofTheRead;
        
        this.entryRef = entryRef;
        
        this.landedBlock = landedBlock;
        
        this.block = block;
        
        this.blockHash = blockHash;
        
        this.sources = sources;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String chainUid() {
        return this.chainUid;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public boolean ofTheRead() {
        return this.ofTheRead;
    }
    
    public java.lang.String entryRef() {
        return this.entryRef;
    }
    
    public long landedBlock() {
        return this.landedBlock;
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
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setChainUid(java.lang.String chainUid) {
        this.chainUid = chainUid;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setOfTheRead(boolean ofTheRead) {
        this.ofTheRead = ofTheRead;
    }
    public void setEntryRef(java.lang.String entryRef) {
        this.entryRef = entryRef;
    }
    public void setLandedBlock(long landedBlock) {
        this.landedBlock = landedBlock;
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
        if (other instanceof ZetherSecondAuditorPlace) {
            ZetherSecondAuditorPlace t = (ZetherSecondAuditorPlace) other;
            return (
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(chainUid, t.chainUid) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              ofTheRead == t.ofTheRead && 
              
              java.util.Objects.equals(entryRef, t.entryRef) && 
              
              landedBlock == t.landedBlock && 
              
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
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(chainUid);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.lang.Boolean.hashCode(ofTheRead);
        result = 31 * result + java.util.Objects.hashCode(entryRef);
        result = 31 * result + java.lang.Long.hashCode(landedBlock);
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(blockHash);
        result = 31 * result + java.util.Objects.hashCode(sources);
        return result;
    }

    
    
    

}


