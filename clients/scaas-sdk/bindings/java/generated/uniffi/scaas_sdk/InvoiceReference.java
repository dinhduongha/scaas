package uniffi.scaas_sdk;

/**
 * An invoice's reference: `pay_no` committed to with `salt`, both `0x` + 64 hex.
 */
public class InvoiceReference {
    private java.lang.String salt;
    private java.lang.String payNo;

    public InvoiceReference(
        java.lang.String salt, 
        java.lang.String payNo
    ) {
        
        this.salt = salt;
        
        this.payNo = payNo;
    }
    
    public java.lang.String salt() {
        return this.salt;
    }
    
    public java.lang.String payNo() {
        return this.payNo;
    }
    public void setSalt(java.lang.String salt) {
        this.salt = salt;
    }
    public void setPayNo(java.lang.String payNo) {
        this.payNo = payNo;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof InvoiceReference) {
            InvoiceReference t = (InvoiceReference) other;
            return (
              java.util.Objects.equals(salt, t.salt) && 
              
              java.util.Objects.equals(payNo, t.payNo)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(salt);
        result = 31 * result + java.util.Objects.hashCode(payNo);
        return result;
    }

    
    
    

}


