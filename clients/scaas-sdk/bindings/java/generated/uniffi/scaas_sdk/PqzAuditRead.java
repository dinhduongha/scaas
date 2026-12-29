package uniffi.scaas_sdk;

/**
 * One balance entry as its recorded auditor reads it.
 */
public class PqzAuditRead {
    private java.lang.String entryRef;
    private java.lang.String fromUa;
    private long sendCounter;
    private PqzAuditEntry entry;
    /**
     * the auditor the entry records, which is this key's UA, the epoch it was the token's in and the version of its key
     */
    private java.lang.String auditor;
    private long auditorEpoch;
    private long keyVersion;
    private java.util.List<PqzAuditLeg> legs;
    /**
     * of a payment with tax alone
     */
    private PqzAuditTax tax;
    /**
     * what the key this read used is exposed to, where the caller had to accept it
     */
    private java.lang.String keyExposure;
    /**
     * the final block all of it was read at
     */
    private long block;
    private java.lang.String blockHash;

    public PqzAuditRead(
        java.lang.String entryRef, 
        java.lang.String fromUa, 
        long sendCounter, 
        PqzAuditEntry entry, 
        java.lang.String auditor, 
        long auditorEpoch, 
        long keyVersion, 
        java.util.List<PqzAuditLeg> legs, 
        PqzAuditTax tax, 
        java.lang.String keyExposure, 
        long block, 
        java.lang.String blockHash
    ) {
        
        this.entryRef = entryRef;
        
        this.fromUa = fromUa;
        
        this.sendCounter = sendCounter;
        
        this.entry = entry;
        
        this.auditor = auditor;
        
        this.auditorEpoch = auditorEpoch;
        
        this.keyVersion = keyVersion;
        
        this.legs = legs;
        
        this.tax = tax;
        
        this.keyExposure = keyExposure;
        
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
    
    public PqzAuditEntry entry() {
        return this.entry;
    }
    
    public java.lang.String auditor() {
        return this.auditor;
    }
    
    public long auditorEpoch() {
        return this.auditorEpoch;
    }
    
    public long keyVersion() {
        return this.keyVersion;
    }
    
    public java.util.List<PqzAuditLeg> legs() {
        return this.legs;
    }
    
    public PqzAuditTax tax() {
        return this.tax;
    }
    
    public java.lang.String keyExposure() {
        return this.keyExposure;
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
    public void setEntry(PqzAuditEntry entry) {
        this.entry = entry;
    }
    public void setAuditor(java.lang.String auditor) {
        this.auditor = auditor;
    }
    public void setAuditorEpoch(long auditorEpoch) {
        this.auditorEpoch = auditorEpoch;
    }
    public void setKeyVersion(long keyVersion) {
        this.keyVersion = keyVersion;
    }
    public void setLegs(java.util.List<PqzAuditLeg> legs) {
        this.legs = legs;
    }
    public void setTax(PqzAuditTax tax) {
        this.tax = tax;
    }
    public void setKeyExposure(java.lang.String keyExposure) {
        this.keyExposure = keyExposure;
    }
    public void setBlock(long block) {
        this.block = block;
    }
    public void setBlockHash(java.lang.String blockHash) {
        this.blockHash = blockHash;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAuditRead) {
            PqzAuditRead t = (PqzAuditRead) other;
            return (
              java.util.Objects.equals(entryRef, t.entryRef) && 
              
              java.util.Objects.equals(fromUa, t.fromUa) && 
              
              sendCounter == t.sendCounter && 
              
              java.util.Objects.equals(entry, t.entry) && 
              
              java.util.Objects.equals(auditor, t.auditor) && 
              
              auditorEpoch == t.auditorEpoch && 
              
              keyVersion == t.keyVersion && 
              
              java.util.Objects.equals(legs, t.legs) && 
              
              java.util.Objects.equals(tax, t.tax) && 
              
              java.util.Objects.equals(keyExposure, t.keyExposure) && 
              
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
        result = 31 * result + java.lang.Long.hashCode(auditorEpoch);
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.util.Objects.hashCode(legs);
        result = 31 * result + java.util.Objects.hashCode(tax);
        result = 31 * result + java.util.Objects.hashCode(keyExposure);
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(blockHash);
        return result;
    }

    
    
    

}


