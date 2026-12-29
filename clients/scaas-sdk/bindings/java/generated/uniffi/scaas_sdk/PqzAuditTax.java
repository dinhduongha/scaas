package uniffi.scaas_sdk;

/**
 * The public parts of a payment with tax, and its reference. The legs are the net, the tax and, with a fee payee, the hidden fee,
 * in this order.
 */
public class PqzAuditTax {
    private byte taxClass;
    private java.lang.String payee;
    private java.lang.String taxAccount;
    /**
     * `None`: no hidden fee
     */
    private java.lang.String feePayee;
    private java.lang.String payId;
    /**
     * `None`: the payment gave none on chain, or the token has no opening, on which no auditor reads one
     */
    private InvoiceReference reference;

    public PqzAuditTax(
        byte taxClass, 
        java.lang.String payee, 
        java.lang.String taxAccount, 
        java.lang.String feePayee, 
        java.lang.String payId, 
        InvoiceReference reference
    ) {
        
        this.taxClass = taxClass;
        
        this.payee = payee;
        
        this.taxAccount = taxAccount;
        
        this.feePayee = feePayee;
        
        this.payId = payId;
        
        this.reference = reference;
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
    
    public InvoiceReference reference() {
        return this.reference;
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
    public void setReference(InvoiceReference reference) {
        this.reference = reference;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAuditTax) {
            PqzAuditTax t = (PqzAuditTax) other;
            return (
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(taxAccount, t.taxAccount) && 
              
              java.util.Objects.equals(feePayee, t.feePayee) && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(reference, t.reference)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Byte.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(taxAccount);
        result = 31 * result + java.util.Objects.hashCode(feePayee);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.util.Objects.hashCode(reference);
        return result;
    }

    
    
    

}


