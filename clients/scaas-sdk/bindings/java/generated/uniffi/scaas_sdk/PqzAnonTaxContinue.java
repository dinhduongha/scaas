package uniffi.scaas_sdk;

/**
 * The next transaction of a taxed payment whose step A was sent: [`Confidential::pqz_anon_tax_continue`].
 */
public class PqzAnonTaxContinue {
    private PqzAnonScanRequest scan;
    /**
     * the nullifier step A spent
     */
    private java.lang.String nullifier;
    private java.lang.String payment;
    /**
     * the seller, `0x` + 64 hex
     */
    private java.lang.String payee;
    /**
     * none: the sender that was confirmed
     */
    private PqzAnonOwedBy by;
    /**
     * the blocks from the head to its `validUntilBlock` where the confirmed one is past
     */
    private long validBlocks;
    /**
     * another split, class, fee or reference than confirmed, or, where the kept payment is lost, all of it again. It is shown and waits
     */
    private PqzAnonTaxTerms terms;
    /**
     * pay the seller by the plain step B, no tax paid by it: the person's own choice, never the SDK's
     */
    private boolean untaxed;
    private java.util.List<java.lang.String> readWith;
    private boolean readAgreed;

    public PqzAnonTaxContinue(
        PqzAnonScanRequest scan, 
        java.lang.String nullifier, 
        java.lang.String payment, 
        java.lang.String payee, 
        PqzAnonOwedBy by, 
        long validBlocks, 
        PqzAnonTaxTerms terms, 
        boolean untaxed, 
        java.util.List<java.lang.String> readWith, 
        boolean readAgreed
    ) {
        
        this.scan = scan;
        
        this.nullifier = nullifier;
        
        this.payment = payment;
        
        this.payee = payee;
        
        this.by = by;
        
        this.validBlocks = validBlocks;
        
        this.terms = terms;
        
        this.untaxed = untaxed;
        
        this.readWith = readWith;
        
        this.readAgreed = readAgreed;
    }
    
    public PqzAnonScanRequest scan() {
        return this.scan;
    }
    
    public java.lang.String nullifier() {
        return this.nullifier;
    }
    
    public java.lang.String payment() {
        return this.payment;
    }
    
    public java.lang.String payee() {
        return this.payee;
    }
    
    public PqzAnonOwedBy by() {
        return this.by;
    }
    
    public long validBlocks() {
        return this.validBlocks;
    }
    
    public PqzAnonTaxTerms terms() {
        return this.terms;
    }
    
    public boolean untaxed() {
        return this.untaxed;
    }
    
    public java.util.List<java.lang.String> readWith() {
        return this.readWith;
    }
    
    public boolean readAgreed() {
        return this.readAgreed;
    }
    public void setScan(PqzAnonScanRequest scan) {
        this.scan = scan;
    }
    public void setNullifier(java.lang.String nullifier) {
        this.nullifier = nullifier;
    }
    public void setPayment(java.lang.String payment) {
        this.payment = payment;
    }
    public void setPayee(java.lang.String payee) {
        this.payee = payee;
    }
    public void setBy(PqzAnonOwedBy by) {
        this.by = by;
    }
    public void setValidBlocks(long validBlocks) {
        this.validBlocks = validBlocks;
    }
    public void setTerms(PqzAnonTaxTerms terms) {
        this.terms = terms;
    }
    public void setUntaxed(boolean untaxed) {
        this.untaxed = untaxed;
    }
    public void setReadWith(java.util.List<java.lang.String> readWith) {
        this.readWith = readWith;
    }
    public void setReadAgreed(boolean readAgreed) {
        this.readAgreed = readAgreed;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonTaxContinue) {
            PqzAnonTaxContinue t = (PqzAnonTaxContinue) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(nullifier, t.nullifier) && 
              
              java.util.Objects.equals(payment, t.payment) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(by, t.by) && 
              
              validBlocks == t.validBlocks && 
              
              java.util.Objects.equals(terms, t.terms) && 
              
              untaxed == t.untaxed && 
              
              java.util.Objects.equals(readWith, t.readWith) && 
              
              readAgreed == t.readAgreed
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(scan);
        result = 31 * result + java.util.Objects.hashCode(nullifier);
        result = 31 * result + java.util.Objects.hashCode(payment);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(by);
        result = 31 * result + java.lang.Long.hashCode(validBlocks);
        result = 31 * result + java.util.Objects.hashCode(terms);
        result = 31 * result + java.lang.Boolean.hashCode(untaxed);
        result = 31 * result + java.util.Objects.hashCode(readWith);
        result = 31 * result + java.lang.Boolean.hashCode(readAgreed);
        return result;
    }

    
    
    

}


