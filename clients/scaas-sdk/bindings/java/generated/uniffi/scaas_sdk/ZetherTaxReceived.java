package uniffi.scaas_sdk;

/**
 * One taxed payment's credit to the account: its own leg's amount alone.
 */
public class ZetherTaxReceived {
    private long pendingSeq;
    private ZetherTaxReceiver receiver;
    /**
     * decimal, in shielded units
     */
    private java.lang.String amount;
    /**
     * the payer and the payment's reference; `None`: paid from the pool, whose payer no state names
     */
    private java.lang.String fromUa;
    private java.lang.String entryRef;
    /**
     * a payment from the pool: its spend's nullifier
     */
    private java.lang.String nullifier;
    /**
     * the class of the payment's record, which the payer named
     */
    private byte taxClass;
    /**
     * that class and the other words the payment was held to, as they were when it landed
     */
    private TaxLanding landing;
    private java.lang.String payId;
    private java.lang.String payee;
    private java.lang.String taxAccount;
    /**
     * out of the envelope sealed to this account; `None` without one it can open
     */
    private InvoiceReference reference;
    /**
     * the second auditor the payment names; `None`: none
     */
    private ZetherSecondAuditorOf secondAuditor;

    public ZetherTaxReceived(
        long pendingSeq, 
        ZetherTaxReceiver receiver, 
        java.lang.String amount, 
        java.lang.String fromUa, 
        java.lang.String entryRef, 
        java.lang.String nullifier, 
        byte taxClass, 
        TaxLanding landing, 
        java.lang.String payId, 
        java.lang.String payee, 
        java.lang.String taxAccount, 
        InvoiceReference reference, 
        ZetherSecondAuditorOf secondAuditor
    ) {
        
        this.pendingSeq = pendingSeq;
        
        this.receiver = receiver;
        
        this.amount = amount;
        
        this.fromUa = fromUa;
        
        this.entryRef = entryRef;
        
        this.nullifier = nullifier;
        
        this.taxClass = taxClass;
        
        this.landing = landing;
        
        this.payId = payId;
        
        this.payee = payee;
        
        this.taxAccount = taxAccount;
        
        this.reference = reference;
        
        this.secondAuditor = secondAuditor;
    }
    
    public long pendingSeq() {
        return this.pendingSeq;
    }
    
    public ZetherTaxReceiver receiver() {
        return this.receiver;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public java.lang.String fromUa() {
        return this.fromUa;
    }
    
    public java.lang.String entryRef() {
        return this.entryRef;
    }
    
    public java.lang.String nullifier() {
        return this.nullifier;
    }
    
    public byte taxClass() {
        return this.taxClass;
    }
    
    public TaxLanding landing() {
        return this.landing;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public java.lang.String payee() {
        return this.payee;
    }
    
    public java.lang.String taxAccount() {
        return this.taxAccount;
    }
    
    public InvoiceReference reference() {
        return this.reference;
    }
    
    public ZetherSecondAuditorOf secondAuditor() {
        return this.secondAuditor;
    }
    public void setPendingSeq(long pendingSeq) {
        this.pendingSeq = pendingSeq;
    }
    public void setReceiver(ZetherTaxReceiver receiver) {
        this.receiver = receiver;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setFromUa(java.lang.String fromUa) {
        this.fromUa = fromUa;
    }
    public void setEntryRef(java.lang.String entryRef) {
        this.entryRef = entryRef;
    }
    public void setNullifier(java.lang.String nullifier) {
        this.nullifier = nullifier;
    }
    public void setTaxClass(byte taxClass) {
        this.taxClass = taxClass;
    }
    public void setLanding(TaxLanding landing) {
        this.landing = landing;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setPayee(java.lang.String payee) {
        this.payee = payee;
    }
    public void setTaxAccount(java.lang.String taxAccount) {
        this.taxAccount = taxAccount;
    }
    public void setReference(InvoiceReference reference) {
        this.reference = reference;
    }
    public void setSecondAuditor(ZetherSecondAuditorOf secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxReceived) {
            ZetherTaxReceived t = (ZetherTaxReceived) other;
            return (
              pendingSeq == t.pendingSeq && 
              
              java.util.Objects.equals(receiver, t.receiver) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(fromUa, t.fromUa) && 
              
              java.util.Objects.equals(entryRef, t.entryRef) && 
              
              java.util.Objects.equals(nullifier, t.nullifier) && 
              
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(landing, t.landing) && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(taxAccount, t.taxAccount) && 
              
              java.util.Objects.equals(reference, t.reference) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(pendingSeq);
        result = 31 * result + java.util.Objects.hashCode(receiver);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(fromUa);
        result = 31 * result + java.util.Objects.hashCode(entryRef);
        result = 31 * result + java.util.Objects.hashCode(nullifier);
        result = 31 * result + java.lang.Byte.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(landing);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(taxAccount);
        result = 31 * result + java.util.Objects.hashCode(reference);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


