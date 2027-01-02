package uniffi.scaas_sdk;

/**
 * `pqz_anon_withdraw`: a payout of a note, the rest its change.
 */
public class PqzAnonWithdraw {
    /**
     * the pool and the UA whose note it is; its `asp` stays empty: the lists are the last scan's
     */
    private PqzAnonScanRequest scan;
    private PqzAnonNoteId note;
    /**
     * the live note's leaf as the note list showed it ([`super::scan::PqzAnonNote`]): the one this payout is of. Once a spend moved
     * the note on, the same request is `Argument`, never a second payment from its change (PQP-0092)
     */
    private int position;
    private PqzAnonPayout payout;
    private java.lang.String amount;
    private PqzAnonCarrier by;
    /**
     * under `CREATOR`: whom the change pays; none: the wallet itself
     */
    private AnonPayee payee;
    private AnonPayeeTerms confirmed;
    /**
     * the change that payee receives, when the person chose it (PQP-0093)
     */
    private java.lang.String change;
    /**
     * the blocks from the head to its `validUntilBlock`
     */
    private long validBlocks;
    /**
     * a second auditor for a hidden payout alone ([`PqzSecondAuditor`]; none: none, and the SDK never proposes one), reviewed first by
     * [`Confidential::pqz_pool_withdraw_second_auditor_review`]. `SecondAuditorFormUnsupported` with a public one. A next attempt keeps
     * it, its reference too
     */
    private PqzSecondAuditor secondAuditor;

    public PqzAnonWithdraw(
        PqzAnonScanRequest scan, 
        PqzAnonNoteId note, 
        int position, 
        PqzAnonPayout payout, 
        java.lang.String amount, 
        PqzAnonCarrier by, 
        AnonPayee payee, 
        AnonPayeeTerms confirmed, 
        java.lang.String change, 
        long validBlocks, 
        PqzSecondAuditor secondAuditor
    ) {
        
        this.scan = scan;
        
        this.note = note;
        
        this.position = position;
        
        this.payout = payout;
        
        this.amount = amount;
        
        this.by = by;
        
        this.payee = payee;
        
        this.confirmed = confirmed;
        
        this.change = change;
        
        this.validBlocks = validBlocks;
        
        this.secondAuditor = secondAuditor;
    }
    
    public PqzAnonScanRequest scan() {
        return this.scan;
    }
    
    public PqzAnonNoteId note() {
        return this.note;
    }
    
    public int position() {
        return this.position;
    }
    
    public PqzAnonPayout payout() {
        return this.payout;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public PqzAnonCarrier by() {
        return this.by;
    }
    
    public AnonPayee payee() {
        return this.payee;
    }
    
    public AnonPayeeTerms confirmed() {
        return this.confirmed;
    }
    
    public java.lang.String change() {
        return this.change;
    }
    
    public long validBlocks() {
        return this.validBlocks;
    }
    
    public PqzSecondAuditor secondAuditor() {
        return this.secondAuditor;
    }
    public void setScan(PqzAnonScanRequest scan) {
        this.scan = scan;
    }
    public void setNote(PqzAnonNoteId note) {
        this.note = note;
    }
    public void setPosition(int position) {
        this.position = position;
    }
    public void setPayout(PqzAnonPayout payout) {
        this.payout = payout;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setBy(PqzAnonCarrier by) {
        this.by = by;
    }
    public void setPayee(AnonPayee payee) {
        this.payee = payee;
    }
    public void setConfirmed(AnonPayeeTerms confirmed) {
        this.confirmed = confirmed;
    }
    public void setChange(java.lang.String change) {
        this.change = change;
    }
    public void setValidBlocks(long validBlocks) {
        this.validBlocks = validBlocks;
    }
    public void setSecondAuditor(PqzSecondAuditor secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonWithdraw) {
            PqzAnonWithdraw t = (PqzAnonWithdraw) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(note, t.note) && 
              
              position == t.position && 
              
              java.util.Objects.equals(payout, t.payout) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(by, t.by) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(confirmed, t.confirmed) && 
              
              java.util.Objects.equals(change, t.change) && 
              
              validBlocks == t.validBlocks && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(scan);
        result = 31 * result + java.util.Objects.hashCode(note);
        result = 31 * result + java.lang.Integer.hashCode(position);
        result = 31 * result + java.util.Objects.hashCode(payout);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(by);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(confirmed);
        result = 31 * result + java.util.Objects.hashCode(change);
        result = 31 * result + java.lang.Long.hashCode(validBlocks);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


