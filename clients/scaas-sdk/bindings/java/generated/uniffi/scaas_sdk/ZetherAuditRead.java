package uniffi.scaas_sdk;

/**
 * One balance entry as its recorded auditor reads it.
 */
public class ZetherAuditRead {
    private java.lang.String entryRef;
    private java.lang.String fromUa;
    private long sendCounter;
    private ZetherAuditEntry entry;
    /**
     * the auditor the entry records, which is this key's account, and the line it stood on
     */
    private java.lang.String auditor;
    private ZetherAuditLine line;
    private java.util.List<ZetherAuditLeg> legs;
    /**
     * of a taxed payment alone
     */
    private ZetherAuditTax tax;
    /**
     * the final block all of it was read at
     */
    private long block;
    private java.lang.String blockHash;

    public ZetherAuditRead(
        java.lang.String entryRef, 
        java.lang.String fromUa, 
        long sendCounter, 
        ZetherAuditEntry entry, 
        java.lang.String auditor, 
        ZetherAuditLine line, 
        java.util.List<ZetherAuditLeg> legs, 
        ZetherAuditTax tax, 
        long block, 
        java.lang.String blockHash
    ) {
        
        this.entryRef = entryRef;
        
        this.fromUa = fromUa;
        
        this.sendCounter = sendCounter;
        
        this.entry = entry;
        
        this.auditor = auditor;
        
        this.line = line;
        
        this.legs = legs;
        
        this.tax = tax;
        
        this.block = block;
        
        this.blockHash = blockHash;
    }
    
    public java.lang.String entryRef() {
        return this.entryRef;
    }
    
    public java.lang.String fromUa() {
        return this.fromUa;
    }
    
    public long sendCounter() {
        return this.sendCounter;
    }
    
    public ZetherAuditEntry entry() {
        return this.entry;
    }
    
    public java.lang.String auditor() {
        return this.auditor;
    }
    
    public ZetherAuditLine line() {
        return this.line;
    }
    
    public java.util.List<ZetherAuditLeg> legs() {
        return this.legs;
    }
    
    public ZetherAuditTax tax() {
        return this.tax;
    }
    
    public long block() {
        return this.block;
    }
    
    public java.lang.String blockHash() {
        return this.blockHash;
    }
    public void setEntryRef(java.lang.String entryRef) {
        this.entryRef = entryRef;
    }
    public void setFromUa(java.lang.String fromUa) {
        this.fromUa = fromUa;
    }
    public void setSendCounter(long sendCounter) {
        this.sendCounter = sendCounter;
    }
    public void setEntry(ZetherAuditEntry entry) {
        this.entry = entry;
    }
    public void setAuditor(java.lang.String auditor) {
        this.auditor = auditor;
    }
    public void setLine(ZetherAuditLine line) {
        this.line = line;
    }
    public void setLegs(java.util.List<ZetherAuditLeg> legs) {
        this.legs = legs;
    }
    public void setTax(ZetherAuditTax tax) {
        this.tax = tax;
    }
    public void setBlock(long block) {
        this.block = block;
    }
    public void setBlockHash(java.lang.String blockHash) {
        this.blockHash = blockHash;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAuditRead) {
            ZetherAuditRead t = (ZetherAuditRead) other;
            return (
              java.util.Objects.equals(entryRef, t.entryRef) && 
              
              java.util.Objects.equals(fromUa, t.fromUa) && 
              
              sendCounter == t.sendCounter && 
              
              java.util.Objects.equals(entry, t.entry) && 
              
              java.util.Objects.equals(auditor, t.auditor) && 
              
              java.util.Objects.equals(line, t.line) && 
              
              java.util.Objects.equals(legs, t.legs) && 
              
              java.util.Objects.equals(tax, t.tax) && 
              
              block == t.block && 
              
              java.util.Objects.equals(blockHash, t.blockHash)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(entryRef);
        result = 31 * result + java.util.Objects.hashCode(fromUa);
        result = 31 * result + java.lang.Long.hashCode(sendCounter);
        result = 31 * result + java.util.Objects.hashCode(entry);
        result = 31 * result + java.util.Objects.hashCode(auditor);
        result = 31 * result + java.util.Objects.hashCode(line);
        result = 31 * result + java.util.Objects.hashCode(legs);
        result = 31 * result + java.util.Objects.hashCode(tax);
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(blockHash);
        return result;
    }

    
    
    

}


