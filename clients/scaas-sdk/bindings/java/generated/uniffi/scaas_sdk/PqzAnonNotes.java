package uniffi.scaas_sdk;

/**
 * The pool's notes as of a final block.
 */
public class PqzAnonNotes {
    /**
     * the final block of the last scan (none before the first)
     */
    private java.lang.Long block;
    private java.util.List<PqzAnonNote> notes;
    /**
     * `AspListRefused`: the lists of this call, by their place in it, that were dropped (malformed, over the caller's limit, or of
     * no root of the ASP's window)
     */
    private int[] aspRefused;

    public PqzAnonNotes(
        java.lang.Long block, 
        java.util.List<PqzAnonNote> notes, 
        int[] aspRefused
    ) {
        
        this.block = block;
        
        this.notes = notes;
        
        this.aspRefused = aspRefused;
    }
    
    public java.lang.Long block() {
        return this.block;
    }
    
    public java.util.List<PqzAnonNote> notes() {
        return this.notes;
    }
    
    public int[] aspRefused() {
        return this.aspRefused;
    }
    public void setBlock(java.lang.Long block) {
        this.block = block;
    }
    public void setNotes(java.util.List<PqzAnonNote> notes) {
        this.notes = notes;
    }
    public void setAspRefused(int[] aspRefused) {
        this.aspRefused = aspRefused;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonNotes) {
            PqzAnonNotes t = (PqzAnonNotes) other;
            return (
              java.util.Objects.equals(block, t.block) && 
              
              java.util.Objects.equals(notes, t.notes) && 
              
              java.util.Objects.equals(aspRefused, t.aspRefused)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(notes);
        result = 31 * result + java.util.Objects.hashCode(aspRefused);
        return result;
    }

    
    
    

}


