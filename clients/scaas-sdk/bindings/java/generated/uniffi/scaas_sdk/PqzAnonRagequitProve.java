package uniffi.scaas_sdk;

/**
 * `pqz_anon_ragequit_prove`: the owner's half of a cooperative exit.
 */
public class PqzAnonRagequitProve {
    private PqzAnonScanRequest scan;
    private PqzAnonNoteId note;
    private PqzAnonRagequitTerms confirmed;
    private long validBlocks;

    public PqzAnonRagequitProve(
        PqzAnonScanRequest scan, 
        PqzAnonNoteId note, 
        PqzAnonRagequitTerms confirmed, 
        long validBlocks
    ) {
        
        this.scan = scan;
        
        this.note = note;
        
        this.confirmed = confirmed;
        
        this.validBlocks = validBlocks;
    }
    
    public PqzAnonScanRequest scan() {
        return this.scan;
    }
    
    public PqzAnonNoteId note() {
        return this.note;
    }
    
    public PqzAnonRagequitTerms confirmed() {
        return this.confirmed;
    }
    
    public long validBlocks() {
        return this.validBlocks;
    }
    public void setScan(PqzAnonScanRequest scan) {
        this.scan = scan;
    }
    public void setNote(PqzAnonNoteId note) {
        this.note = note;
    }
    public void setConfirmed(PqzAnonRagequitTerms confirmed) {
        this.confirmed = confirmed;
    }
    public void setValidBlocks(long validBlocks) {
        this.validBlocks = validBlocks;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonRagequitProve) {
            PqzAnonRagequitProve t = (PqzAnonRagequitProve) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(note, t.note) && 
              
              java.util.Objects.equals(confirmed, t.confirmed) && 
              
              validBlocks == t.validBlocks
              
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
        result = 31 * result + java.lang.Long.hashCode(validBlocks);
        return result;
    }

    
    
    

}


