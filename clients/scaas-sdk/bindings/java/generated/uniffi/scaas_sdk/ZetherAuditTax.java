package uniffi.scaas_sdk;

/**
 * The tax record's public parts. The legs are the net, the tax and, with a fee payee, the hidden fee, in this order.
 */
public class ZetherAuditTax {
    private byte taxClass;
    private java.lang.String payee;
    private java.lang.String taxAccount;
    /**
     * `None`: no hidden fee
     */
    private java.lang.String feePayee;
    private java.lang.String payId;

    public ZetherAuditTax(
        byte taxClass, 
        java.lang.String payee, 
        java.lang.String taxAccount, 
        java.lang.String feePayee, 
        java.lang.String payId
    ) {
        
        this.taxClass = taxClass;
        
        this.payee = payee;
        
        this.taxAccount = taxAccount;
        
        this.feePayee = feePayee;
        
        this.payId = payId;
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

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAuditTax) {
            ZetherAuditTax t = (ZetherAuditTax) other;
            return (
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(taxAccount, t.taxAccount) && 
              
              java.util.Objects.equals(feePayee, t.feePayee) && 
              
              java.util.Objects.equals(payId, t.payId)
              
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
        return result;
    }

    
    
    

}


