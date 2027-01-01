package uniffi.scaas_sdk;

/**
 * One taxed payment the account made, as its record and its key say. Amounts are decimal, in shielded units.
 */
public class ZetherTaxSentPayment {
    private long sendCounter;
    private java.lang.String entryRef;
    private byte taxClass;
    private java.lang.String payee;
    private java.lang.String taxAccount;
    /**
     * `None`: no hidden fee
     */
    private java.lang.String feePayee;
    private java.lang.String payId;
    private java.lang.String net;
    private java.lang.String tax;
    private java.lang.String hiddenFee;
    /**
     * what the envelopes to the payee and to the tax account hold
     */
    private TaxSentReference payeeReference;
    private TaxSentReference taxReference;
    /**
     * the UA of the payment's second auditor, which reads the net; `None`: none
     */
    private java.lang.String secondAuditor;

    public ZetherTaxSentPayment(
        long sendCounter, 
        java.lang.String entryRef, 
        byte taxClass, 
        java.lang.String payee, 
        java.lang.String taxAccount, 
        java.lang.String feePayee, 
        java.lang.String payId, 
        java.lang.String net, 
        java.lang.String tax, 
        java.lang.String hiddenFee, 
        TaxSentReference payeeReference, 
        TaxSentReference taxReference, 
        java.lang.String secondAuditor
    ) {
        
        this.sendCounter = sendCounter;
        
        this.entryRef = entryRef;
        
        this.taxClass = taxClass;
        
        this.payee = payee;
        
        this.taxAccount = taxAccount;
        
        this.feePayee = feePayee;
        
        this.payId = payId;
        
        this.net = net;
        
        this.tax = tax;
        
        this.hiddenFee = hiddenFee;
        
        this.payeeReference = payeeReference;
        
        this.taxReference = taxReference;
        
        this.secondAuditor = secondAuditor;
    }
    
    public long sendCounter() {
        return this.sendCounter;
    }
    
    public java.lang.String entryRef() {
        return this.entryRef;
    }
    
    public byte taxClass() {
        return this.taxClass;
    }
    
    public java.lang.String payee() {
        return this.payee;
    }
    
    public java.lang.String taxAccount() {
        return this.taxAccount;
    }
    
    public java.lang.String feePayee() {
        return this.feePayee;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public java.lang.String net() {
        return this.net;
    }
    
    public java.lang.String tax() {
        return this.tax;
    }
    
    public java.lang.String hiddenFee() {
        return this.hiddenFee;
    }
    
    public TaxSentReference payeeReference() {
        return this.payeeReference;
    }
    
    public TaxSentReference taxReference() {
        return this.taxReference;
    }
    
    public java.lang.String secondAuditor() {
        return this.secondAuditor;
    }
    public void setSendCounter(long sendCounter) {
        this.sendCounter = sendCounter;
    }
    public void setEntryRef(java.lang.String entryRef) {
        this.entryRef = entryRef;
    }
    public void setTaxClass(byte taxClass) {
        this.taxClass = taxClass;
    }
    public void setPayee(java.lang.String payee) {
        this.payee = payee;
    }
    public void setTaxAccount(java.lang.String taxAccount) {
        this.taxAccount = taxAccount;
    }
    public void setFeePayee(java.lang.String feePayee) {
        this.feePayee = feePayee;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setNet(java.lang.String net) {
        this.net = net;
    }
    public void setTax(java.lang.String tax) {
        this.tax = tax;
    }
    public void setHiddenFee(java.lang.String hiddenFee) {
        this.hiddenFee = hiddenFee;
    }
    public void setPayeeReference(TaxSentReference payeeReference) {
        this.payeeReference = payeeReference;
    }
    public void setTaxReference(TaxSentReference taxReference) {
        this.taxReference = taxReference;
    }
    public void setSecondAuditor(java.lang.String secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxSentPayment) {
            ZetherTaxSentPayment t = (ZetherTaxSentPayment) other;
            return (
              sendCounter == t.sendCounter && 
              
              java.util.Objects.equals(entryRef, t.entryRef) && 
              
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(taxAccount, t.taxAccount) && 
              
              java.util.Objects.equals(feePayee, t.feePayee) && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(net, t.net) && 
              
              java.util.Objects.equals(tax, t.tax) && 
              
              java.util.Objects.equals(hiddenFee, t.hiddenFee) && 
              
              java.util.Objects.equals(payeeReference, t.payeeReference) && 
              
              java.util.Objects.equals(taxReference, t.taxReference) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(sendCounter);
        result = 31 * result + java.util.Objects.hashCode(entryRef);
        result = 31 * result + java.lang.Byte.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(taxAccount);
        result = 31 * result + java.util.Objects.hashCode(feePayee);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.util.Objects.hashCode(net);
        result = 31 * result + java.util.Objects.hashCode(tax);
        result = 31 * result + java.util.Objects.hashCode(hiddenFee);
        result = 31 * result + java.util.Objects.hashCode(payeeReference);
        result = 31 * result + java.util.Objects.hashCode(taxReference);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


