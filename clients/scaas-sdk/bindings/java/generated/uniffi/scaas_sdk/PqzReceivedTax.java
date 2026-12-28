package uniffi.scaas_sdk;

/**
 * What state says of the taxed payment a credit is of.
 */
public class PqzReceivedTax {
    private PqzTaxRole role;
    private byte taxClass;
    private java.lang.String payId;

    public PqzReceivedTax(
        PqzTaxRole role, 
        byte taxClass, 
        java.lang.String payId
    ) {
        
        this.role = role;
        
        this.taxClass = taxClass;
        
        this.payId = payId;
    }
    
    public PqzTaxRole role() {
        return this.role;
    }
    
    public byte taxClass() {
        return this.taxClass;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    public void setRole(PqzTaxRole role) {
        this.role = role;
    }
    public void setTaxClass(byte taxClass) {
        this.taxClass = taxClass;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzReceivedTax) {
            PqzReceivedTax t = (PqzReceivedTax) other;
            return (
              java.util.Objects.equals(role, t.role) && 
              
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(payId, t.payId)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(role);
        result = 31 * result + java.lang.Byte.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(payId);
        return result;
    }

    
    
    

}


