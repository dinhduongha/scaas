package uniffi.scaas_sdk;

/**
 * The pool's notes as of a final block.
 */
public class ZetherAnonNotes {
    /**
     * the final block of the last scan (none before the first)
     */
    private java.lang.Long block;
    /**
     * the end of the token's pause as of that block (unix seconds), past or not (none: not paused): while it lasts no note
     * can be withdrawn, and the depositor of a received `CREATOR` note can still revoke it (ZAP-0059)
     */
    private java.lang.Long pausedUntil;
    private java.util.List<ZetherAnonNote> notes;
    /**
     * the received hidden credits (ZAP-0053 (3)), by nullifier, read with the Zether account's key
     */
    private java.util.List<ZetherAnonCredit> credits;
    /**
     * the taxed payments that credit the UA's Zether account (ZPX-0012), read with that account's key as the hidden credits
     */
    private java.util.List<ZetherAnonTaxCredit> taxed;
    /**
     * the taxed payments made from these notes, by line
     */
    private java.util.List<ZetherAnonTaxPayment> paid;
    /**
     * `AspListRefused`: the lists of this call, by their place in it, that were dropped (malformed, over the caller's
     * limit, or of no root of the ASP's window); their evidence is taken as not held
     */
    private int[] aspRefused;

    public ZetherAnonNotes(
        java.lang.Long block, 
        java.lang.Long pausedUntil, 
        java.util.List<ZetherAnonNote> notes, 
        java.util.List<ZetherAnonCredit> credits, 
        java.util.List<ZetherAnonTaxCredit> taxed, 
        java.util.List<ZetherAnonTaxPayment> paid, 
        int[] aspRefused
    ) {
        
        this.block = block;
        
        this.pausedUntil = pausedUntil;
        
        this.notes = notes;
        
        this.credits = credits;
        
        this.taxed = taxed;
        
        this.paid = paid;
        
        this.aspRefused = aspRefused;
    }
    
    public java.lang.Long block() {
        return this.block;
    }
    
    public java.lang.Long pausedUntil() {
        return this.pausedUntil;
    }
    
    public java.util.List<ZetherAnonNote> notes() {
        return this.notes;
    }
    
    public java.util.List<ZetherAnonCredit> credits() {
        return this.credits;
    }
    
    public java.util.List<ZetherAnonTaxCredit> taxed() {
        return this.taxed;
    }
    
    public java.util.List<ZetherAnonTaxPayment> paid() {
        return this.paid;
    }
    
    public int[] aspRefused() {
        return this.aspRefused;
    }
    public void setBlock(java.lang.Long block) {
        this.block = block;
    }
    public void setPausedUntil(java.lang.Long pausedUntil) {
        this.pausedUntil = pausedUntil;
    }
    public void setNotes(java.util.List<ZetherAnonNote> notes) {
        this.notes = notes;
    }
    public void setCredits(java.util.List<ZetherAnonCredit> credits) {
        this.credits = credits;
    }
    public void setTaxed(java.util.List<ZetherAnonTaxCredit> taxed) {
        this.taxed = taxed;
    }
    public void setPaid(java.util.List<ZetherAnonTaxPayment> paid) {
        this.paid = paid;
    }
    public void setAspRefused(int[] aspRefused) {
        this.aspRefused = aspRefused;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonNotes) {
            ZetherAnonNotes t = (ZetherAnonNotes) other;
            return (
              java.util.Objects.equals(block, t.block) && 
              
              java.util.Objects.equals(pausedUntil, t.pausedUntil) && 
              
              java.util.Objects.equals(notes, t.notes) && 
              
              java.util.Objects.equals(credits, t.credits) && 
              
              java.util.Objects.equals(taxed, t.taxed) && 
              
              java.util.Objects.equals(paid, t.paid) && 
              
              java.util.Objects.equals(aspRefused, t.aspRefused)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(pausedUntil);
        result = 31 * result + java.util.Objects.hashCode(notes);
        result = 31 * result + java.util.Objects.hashCode(credits);
        result = 31 * result + java.util.Objects.hashCode(taxed);
        result = 31 * result + java.util.Objects.hashCode(paid);
        result = 31 * result + java.util.Objects.hashCode(aspRefused);
        return result;
    }

    
    
    

}


