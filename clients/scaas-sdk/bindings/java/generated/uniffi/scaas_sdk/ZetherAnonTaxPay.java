package uniffi.scaas_sdk;

/**
 * A taxed payment from a note of the wallet's: `zether_anon_tax_review`, then `zether_anon_tax_pay`.
 */
public class ZetherAnonTaxPay {
    /**
     * the pool, the UA whose note it is and how it is scanned
     */
    private ZetherAnonScanRequest scan;
    private ZetherAnonNoteRef note;
    /**
     * the caller's id of this payment, one for every try of it: the seller's side is read once under it
     */
    private java.lang.String payment;
    private ZetherTaxPay pay;
    /**
     * a fee paid to the gateway inside the payment, its amount hidden: decimal shielded units. What the token's floor makes
     * certain of it lowers the public fee; its payee is the account the gateway names. `None`, 0: no such fee
     */
    private java.lang.String hiddenFee;
    /**
     * the gateway to go through, by its index in the chain's list (`None`: the first that takes it)
     */
    private java.lang.Integer gateway;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): with no relayer
     * and no fee, no gateway asked. Never a default; `Argument` beside a relayer
     */
    private java.lang.String ownAccount;
    /**
     * that account as the person was shown it beside what the chain ties to it, asked before anything is opened or proved
     */
    private ConfirmPayerLink ownLink;
    /**
     * give the auditor its copies where the token leaves it to the payer (`None`: the token's default)
     */
    private ZetherAuditorChoice auditor;
    private ZetherTaxReference reference;
    /**
     * under `CREATOR`: whom the change pays; none: the wallet itself
     */
    private AnonPayee payee;
    private AnonPayeeTerms confirmed;
    /**
     * one of the chain's offsets of `validUntilBlock` from the head's block (ZAP-0052)
     */
    private long validBlocks;
    /**
     * other accounts to ask about in the seller's read, each what the seller is asked, in one order: that read does not show which
     * of them is paid
     */
    private java.util.List<java.lang.String> readWith;
    /**
     * the review says to wait where fewer deposits than this are certain to be able to have funded the payment
     */
    private java.lang.Long leastDeposits;
    /**
     * the UA of a second auditor for this payment alone, which reads the payee's leg (SAU-0070; `None`: none, and the SDK never proposes
     * one). The review says who it is, what it learns and what naming it costs a payer from a note
     */
    private java.lang.String secondAuditor;

    public ZetherAnonTaxPay(
        ZetherAnonScanRequest scan, 
        ZetherAnonNoteRef note, 
        java.lang.String payment, 
        ZetherTaxPay pay, 
        java.lang.String hiddenFee, 
        java.lang.Integer gateway, 
        java.lang.String ownAccount, 
        ConfirmPayerLink ownLink, 
        ZetherAuditorChoice auditor, 
        ZetherTaxReference reference, 
        AnonPayee payee, 
        AnonPayeeTerms confirmed, 
        long validBlocks, 
        java.util.List<java.lang.String> readWith, 
        java.lang.Long leastDeposits, 
        java.lang.String secondAuditor
    ) {
        
        this.scan = scan;
        
        this.note = note;
        
        this.payment = payment;
        
        this.pay = pay;
        
        this.hiddenFee = hiddenFee;
        
        this.gateway = gateway;
        
        this.ownAccount = ownAccount;
        
        this.ownLink = ownLink;
        
        this.auditor = auditor;
        
        this.reference = reference;
        
        this.payee = payee;
        
        this.confirmed = confirmed;
        
        this.validBlocks = validBlocks;
        
        this.readWith = readWith;
        
        this.leastDeposits = leastDeposits;
        
        this.secondAuditor = secondAuditor;
    }
    
    public ZetherAnonScanRequest scan() {
        return this.scan;
    }
    
    public ZetherAnonNoteRef note() {
        return this.note;
    }
    
    public java.lang.String payment() {
        return this.payment;
    }
    
    public ZetherTaxPay pay() {
        return this.pay;
    }
    
    public java.lang.String hiddenFee() {
        return this.hiddenFee;
    }
    
    public java.lang.Integer gateway() {
        return this.gateway;
    }
    
    public java.lang.String ownAccount() {
        return this.ownAccount;
    }
    
    public ConfirmPayerLink ownLink() {
        return this.ownLink;
    }
    
    public ZetherAuditorChoice auditor() {
        return this.auditor;
    }
    
    public ZetherTaxReference reference() {
        return this.reference;
    }
    
    public AnonPayee payee() {
        return this.payee;
    }
    
    public AnonPayeeTerms confirmed() {
        return this.confirmed;
    }
    
    public long validBlocks() {
        return this.validBlocks;
    }
    
    public java.util.List<java.lang.String> readWith() {
        return this.readWith;
    }
    
    public java.lang.Long leastDeposits() {
        return this.leastDeposits;
    }
    
    public java.lang.String secondAuditor() {
        return this.secondAuditor;
    }
    public void setScan(ZetherAnonScanRequest scan) {
        this.scan = scan;
    }
    public void setNote(ZetherAnonNoteRef note) {
        this.note = note;
    }
    public void setPayment(java.lang.String payment) {
        this.payment = payment;
    }
    public void setPay(ZetherTaxPay pay) {
        this.pay = pay;
    }
    public void setHiddenFee(java.lang.String hiddenFee) {
        this.hiddenFee = hiddenFee;
    }
    public void setGateway(java.lang.Integer gateway) {
        this.gateway = gateway;
    }
    public void setOwnAccount(java.lang.String ownAccount) {
        this.ownAccount = ownAccount;
    }
    public void setOwnLink(ConfirmPayerLink ownLink) {
        this.ownLink = ownLink;
    }
    public void setAuditor(ZetherAuditorChoice auditor) {
        this.auditor = auditor;
    }
    public void setReference(ZetherTaxReference reference) {
        this.reference = reference;
    }
    public void setPayee(AnonPayee payee) {
        this.payee = payee;
    }
    public void setConfirmed(AnonPayeeTerms confirmed) {
        this.confirmed = confirmed;
    }
    public void setValidBlocks(long validBlocks) {
        this.validBlocks = validBlocks;
    }
    public void setReadWith(java.util.List<java.lang.String> readWith) {
        this.readWith = readWith;
    }
    public void setLeastDeposits(java.lang.Long leastDeposits) {
        this.leastDeposits = leastDeposits;
    }
    public void setSecondAuditor(java.lang.String secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonTaxPay) {
            ZetherAnonTaxPay t = (ZetherAnonTaxPay) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(note, t.note) && 
              
              java.util.Objects.equals(payment, t.payment) && 
              
              java.util.Objects.equals(pay, t.pay) && 
              
              java.util.Objects.equals(hiddenFee, t.hiddenFee) && 
              
              java.util.Objects.equals(gateway, t.gateway) && 
              
              java.util.Objects.equals(ownAccount, t.ownAccount) && 
              
              java.util.Objects.equals(ownLink, t.ownLink) && 
              
              java.util.Objects.equals(auditor, t.auditor) && 
              
              java.util.Objects.equals(reference, t.reference) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(confirmed, t.confirmed) && 
              
              validBlocks == t.validBlocks && 
              
              java.util.Objects.equals(readWith, t.readWith) && 
              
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
        result = 31 * result + java.util.Objects.hashCode(payment);
        result = 31 * result + java.util.Objects.hashCode(pay);
        result = 31 * result + java.util.Objects.hashCode(hiddenFee);
        result = 31 * result + java.util.Objects.hashCode(gateway);
        result = 31 * result + java.util.Objects.hashCode(ownAccount);
        result = 31 * result + java.util.Objects.hashCode(ownLink);
        result = 31 * result + java.util.Objects.hashCode(auditor);
        result = 31 * result + java.util.Objects.hashCode(reference);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(confirmed);
        result = 31 * result + java.lang.Long.hashCode(validBlocks);
        result = 31 * result + java.util.Objects.hashCode(readWith);
        result = 31 * result + java.util.Objects.hashCode(leastDeposits);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


