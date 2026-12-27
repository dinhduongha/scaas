package uniffi.scaas_sdk;

/**
 * `zether_anon_ragequit_prove`: the owner's half of the cooperative exit.
 */
public class ZetherAnonRagequitProve {
    private ZetherAnonScanRequest scan;
    private ZetherAnonNoteRef note;
    private ZetherAnonRagequitTerms confirmed;
    private long validUntilBlock;

    public ZetherAnonRagequitProve(
        ZetherAnonScanRequest scan, 
        ZetherAnonNoteRef note, 
        ZetherAnonRagequitTerms confirmed, 
        long validUntilBlock
    ) {
        
        this.scan = scan;
        
        this.note = note;
        
        this.confirmed = confirmed;
        
        this.validUntilBlock = validUntilBlock;
    }
    
    public ZetherAnonScanRequest scan() {
        return this.scan;
    }
    
    public ZetherAnonNoteRef note() {
        return this.note;
    }
    
    public ZetherAnonRagequitTerms confirmed() {
        return this.confirmed;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    public void setScan(ZetherAnonScanRequest scan) {
        this.scan = scan;
    }
    public void setNote(ZetherAnonNoteRef note) {
        this.note = note;
    }
    public void setConfirmed(ZetherAnonRagequitTerms confirmed) {
        this.confirmed = confirmed;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonRagequitProve) {
            ZetherAnonRagequitProve t = (ZetherAnonRagequitProve) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(note, t.note) && 
              
              java.util.Objects.equals(confirmed, t.confirmed) && 
              
              validUntilBlock == t.validUntilBlock
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(scan);
        result = 31 * result + java.util.Objects.hashCode(note);
        result = 31 * result + java.util.Objects.hashCode(confirmed);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        return result;
    }

    
    
    

}


