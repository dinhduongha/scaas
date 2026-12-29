package uniffi.scaas_sdk;

/**
 * A payment with tax from the pool, as its payer reads it back from state alone (PPX-0013, PPX-0044): the stored ciphertexts are the
 * ones this wallet's seed encrypts.
 */
public class PqzAnonTaxPaid {
    /**
     * `0x` + 64 hex each
     */
    private java.lang.String payee;
    private java.lang.String taxAccount;
    /**
     * `None`: no hidden fee
     */
    private java.lang.String feePayee;
    private byte taxClass;
    private java.lang.String payId;
    /**
     * decimal, in shielded units
     */
    private PqzTaxSentAmounts amounts;
    private TaxSentReference reference;

    public PqzAnonTaxPaid(
        java.lang.String payee, 
        java.lang.String taxAccount, 
        java.lang.String feePayee, 
        byte taxClass, 
        java.lang.String payId, 
        PqzTaxSentAmounts amounts, 
        TaxSentReference reference
    ) {
        
        this.payee = payee;
        
        this.taxAccount = taxAccount;
        
        this.feePayee = feePayee;
        
        this.taxClass = taxClass;
        
        this.payId = payId;
        
        this.amounts = amounts;
        
        this.reference = reference;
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
    
    public byte taxClass() {
        return this.taxClass;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public PqzTaxSentAmounts amounts() {
        return this.amounts;
    }
    
    public TaxSentReference reference() {
        return this.reference;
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
    public void setTaxClass(byte taxClass) {
        this.taxClass = taxClass;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setAmounts(PqzTaxSentAmounts amounts) {
        this.amounts = amounts;
    }
    public void setReference(TaxSentReference reference) {
        this.reference = reference;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonTaxPaid) {
            PqzAnonTaxPaid t = (PqzAnonTaxPaid) other;
            return (
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(taxAccount, t.taxAccount) && 
              
              java.util.Objects.equals(feePayee, t.feePayee) && 
              
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(amounts, t.amounts) && 
              
              java.util.Objects.equals(reference, t.reference)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(taxAccount);
        result = 31 * result + java.util.Objects.hashCode(feePayee);
        result = 31 * result + java.lang.Byte.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.util.Objects.hashCode(amounts);
        result = 31 * result + java.util.Objects.hashCode(reference);
        return result;
    }

    
    
    

}


