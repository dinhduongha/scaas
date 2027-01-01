package uniffi.scaas_sdk;

/**
 * A taxed payment from a note of the PQZ pool: [`Confidential::pqz_anon_tax_review`].
 */
public class PqzAnonTaxPay {
    /**
     * the pool and the UA whose note it is; its `asp` stays empty, as a withdraw's
     */
    private PqzAnonScanRequest scan;
    private PqzAnonNoteId note;
    /**
     * the live note's leaf as the note list showed it, as a withdraw's
     */
    private int position;
    /**
     * the caller's id of this payment, one for every try of it: the seller's side is read once under it
     */
    private java.lang.String payment;
    private PqzAnonTaxTerms terms;
    /**
     * who sends step A and, at the fees it fixes, what follows. The own account pays itself no fee: `fee_b` "0", no hidden fee
     */
    private PqzAnonCarrier by;
    /**
     * under `CREATOR`: whom the change pays; none: the wallet itself
     */
    private AnonPayee payee;
    private AnonPayeeTerms confirmed;
    /**
     * the change that payee receives, when the person chose it
     */
    private java.lang.String change;
    /**
     * the blocks from the head to step A's `validUntilBlock`, and from there to the taxed step B's
     */
    private long validBlocks;
    private long afterBlocks;
    /**
     * other sellers to ask about in the seller's read, as [`crate::PqzTaxPayment::read_with`]
     */
    private java.util.List<java.lang.String> readWith;
    /**
     * read by the agreement of three nodes or more even with a node of the user's own: what an envelope to an `msig` needs
     */
    private boolean readAgreed;
    /**
     * the operations `PayIdPaid` named, once the person saw them and goes on
     */
    private java.util.List<java.lang.String> paidConfirmed;
    /**
     * the review shows how many deposits can have funded the payment where they are fewer than this; none: 10
     */
    private java.lang.Long leastDeposits;
    /**
     * a second auditor for this payment alone, `0x` + 64 hex (none: none, and the SDK never proposes one). The review says everything of
     * it (`secondAuditor.…`) and its one confirmation is for that too; the reference is the payment's own
     */
    private java.lang.String secondAuditor;

    public PqzAnonTaxPay(
        PqzAnonScanRequest scan, 
        PqzAnonNoteId note, 
        int position, 
        java.lang.String payment, 
        PqzAnonTaxTerms terms, 
        PqzAnonCarrier by, 
        AnonPayee payee, 
        AnonPayeeTerms confirmed, 
        java.lang.String change, 
        long validBlocks, 
        long afterBlocks, 
        java.util.List<java.lang.String> readWith, 
        boolean readAgreed, 
        java.util.List<java.lang.String> paidConfirmed, 
        java.lang.Long leastDeposits, 
        java.lang.String secondAuditor
    ) {
        
        this.scan = scan;
        
        this.note = note;
        
        this.position = position;
        
        this.payment = payment;
        
        this.terms = terms;
        
        this.by = by;
        
        this.payee = payee;
        
        this.confirmed = confirmed;
        
        this.change = change;
        
        this.validBlocks = validBlocks;
        
        this.afterBlocks = afterBlocks;
        
        this.readWith = readWith;
        
        this.readAgreed = readAgreed;
        
        this.paidConfirmed = paidConfirmed;
        
        this.leastDeposits = leastDeposits;
        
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
    
    public java.lang.String payment() {
        return this.payment;
    }
    
    public PqzAnonTaxTerms terms() {
        return this.terms;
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
    
    public long afterBlocks() {
        return this.afterBlocks;
    }
    
    public java.util.List<java.lang.String> readWith() {
        return this.readWith;
    }
    
    public boolean readAgreed() {
        return this.readAgreed;
    }
    
    public java.util.List<java.lang.String> paidConfirmed() {
        return this.paidConfirmed;
    }
    
    public java.lang.Long leastDeposits() {
        return this.leastDeposits;
    }
    
    public java.lang.String secondAuditor() {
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
    public void setPayment(java.lang.String payment) {
        this.payment = payment;
    }
    public void setTerms(PqzAnonTaxTerms terms) {
        this.terms = terms;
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
    public void setAfterBlocks(long afterBlocks) {
        this.afterBlocks = afterBlocks;
    }
    public void setReadWith(java.util.List<java.lang.String> readWith) {
        this.readWith = readWith;
    }
    public void setReadAgreed(boolean readAgreed) {
        this.readAgreed = readAgreed;
    }
    public void setPaidConfirmed(java.util.List<java.lang.String> paidConfirmed) {
        this.paidConfirmed = paidConfirmed;
    }
    public void setLeastDeposits(java.lang.Long leastDeposits) {
        this.leastDeposits = leastDeposits;
    }
    public void setSecondAuditor(java.lang.String secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonTaxPay) {
            PqzAnonTaxPay t = (PqzAnonTaxPay) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(note, t.note) && 
              
              position == t.position && 
              
              java.util.Objects.equals(payment, t.payment) && 
              
              java.util.Objects.equals(terms, t.terms) && 
              
              java.util.Objects.equals(by, t.by) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(confirmed, t.confirmed) && 
              
              java.util.Objects.equals(change, t.change) && 
              
              validBlocks == t.validBlocks && 
              
              afterBlocks == t.afterBlocks && 
              
              java.util.Objects.equals(readWith, t.readWith) && 
              
              readAgreed == t.readAgreed && 
              
              java.util.Objects.equals(paidConfirmed, t.paidConfirmed) && 
              
              java.util.Objects.equals(leastDeposits, t.leastDeposits) && 
              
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
        result = 31 * result + java.util.Objects.hashCode(payment);
        result = 31 * result + java.util.Objects.hashCode(terms);
        result = 31 * result + java.util.Objects.hashCode(by);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(confirmed);
        result = 31 * result + java.util.Objects.hashCode(change);
        result = 31 * result + java.lang.Long.hashCode(validBlocks);
        result = 31 * result + java.lang.Long.hashCode(afterBlocks);
        result = 31 * result + java.util.Objects.hashCode(readWith);
        result = 31 * result + java.lang.Boolean.hashCode(readAgreed);
        result = 31 * result + java.util.Objects.hashCode(paidConfirmed);
        result = 31 * result + java.util.Objects.hashCode(leastDeposits);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


