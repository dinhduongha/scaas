package uniffi.scaas_sdk;

/**
 * The two terms the owner confirms before its proof (ZAP-0075): the payee of the whole note and its value.
 */
public class ZetherAnonRagequitTerms {
    /**
     * the label's depositor, `0x` + 64 hex
     */
    private java.lang.String depositor;
    private java.lang.String value;

    public ZetherAnonRagequitTerms(
        java.lang.String depositor, 
        java.lang.String value
    ) {
        
        this.depositor = depositor;
        
        this.value = value;
    }
    
    public java.lang.String depositor() {
        return this.depositor;
    }
    
    public java.lang.String value() {
        return this.value;
    }
    public void setDepositor(java.lang.String depositor) {
        this.depositor = depositor;
    }
    public void setValue(java.lang.String value) {
        this.value = value;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonRagequitTerms) {
            ZetherAnonRagequitTerms t = (ZetherAnonRagequitTerms) other;
            return (
              java.util.Objects.equals(depositor, t.depositor) && 
              
              java.util.Objects.equals(value, t.value)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(depositor);
        result = 31 * result + java.util.Objects.hashCode(value);
        return result;
    }

    
    
    

}


