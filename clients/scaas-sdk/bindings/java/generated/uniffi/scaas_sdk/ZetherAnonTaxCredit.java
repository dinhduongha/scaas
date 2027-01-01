package uniffi.scaas_sdk;

/**
 * A taxed payment's credit to the UA: its own leg alone (ZPX-0012).
 */
public class ZetherAnonTaxCredit {
    /**
     * the payment's nullifier, `0x` + 64 hex
     */
    private java.lang.String nf;
    private ZetherTaxReceiver receiver;
    /**
     * `unknown` without the Zether account's key
     */
    private ZetherAnonAmount amount;
    private java.lang.String payee;
    private java.lang.String taxAccount;
    /**
     * the class of the payment's record, which the payer named
     */
    private byte taxClass;
    private java.lang.String payId;
    /**
     * out of the envelope sealed to this account; `None` without one it can open
     */
    private InvoiceReference reference;
    /**
     * the second auditor the payment names; `None`: none
     */
    private ZetherSecondAuditorOf secondAuditor;

    public ZetherAnonTaxCredit(
        java.lang.String nf, 
        ZetherTaxReceiver receiver, 
        ZetherAnonAmount amount, 
        java.lang.String payee, 
        java.lang.String taxAccount, 
        byte taxClass, 
        java.lang.String payId, 
        InvoiceReference reference, 
        ZetherSecondAuditorOf secondAuditor
    ) {
        
        this.nf = nf;
        
        this.receiver = receiver;
        
        this.amount = amount;
        
        this.payee = payee;
        
        this.taxAccount = taxAccount;
        
        this.taxClass = taxClass;
        
        this.payId = payId;
        
        this.reference = reference;
        
        this.secondAuditor = secondAuditor;
    }
    
    public java.lang.String nf() {
        return this.nf;
    }
    
    public ZetherTaxReceiver receiver() {
        return this.receiver;
    }
    
    public ZetherAnonAmount amount() {
        return this.amount;
    }
    
    public java.lang.String payee() {
        return this.payee;
    }
    
    public java.lang.String taxAccount() {
        return this.taxAccount;
    }
    
    public byte taxClass() {
        return this.taxClass;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public InvoiceReference reference() {
        return this.reference;
    }
    
    public ZetherSecondAuditorOf secondAuditor() {
        return this.secondAuditor;
    }
    public void setNf(java.lang.String nf) {
        this.nf = nf;
    }
    public void setReceiver(ZetherTaxReceiver receiver) {
        this.receiver = receiver;
    }
    public void setAmount(ZetherAnonAmount amount) {
        this.amount = amount;
    }
    public void setPayee(java.lang.String payee) {
        this.payee = payee;
    }
    public void setTaxAccount(java.lang.String taxAccount) {
        this.taxAccount = taxAccount;
    }
    public void setTaxClass(byte taxClass) {
        this.taxClass = taxClass;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setReference(InvoiceReference reference) {
        this.reference = reference;
    }
    public void setSecondAuditor(ZetherSecondAuditorOf secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonTaxCredit) {
            ZetherAnonTaxCredit t = (ZetherAnonTaxCredit) other;
            return (
              java.util.Objects.equals(nf, t.nf) && 
              
              java.util.Objects.equals(receiver, t.receiver) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(taxAccount, t.taxAccount) && 
              
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(reference, t.reference) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(nf);
        result = 31 * result + java.util.Objects.hashCode(receiver);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(taxAccount);
        result = 31 * result + java.lang.Byte.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.util.Objects.hashCode(reference);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


