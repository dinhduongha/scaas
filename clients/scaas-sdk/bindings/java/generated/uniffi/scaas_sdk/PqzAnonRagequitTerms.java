package uniffi.scaas_sdk;

/**
 * What each side of a cooperative exit is shown and confirms (PQP-0114).
 */
public class PqzAnonRagequitTerms {
    /**
     * the deposit's depositor, `0x` + 64 hex: the whole note goes to it
     */
    private java.lang.String depositor;
    /**
     * the note's value
     */
    private java.lang.String value;

    public PqzAnonRagequitTerms(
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
        if (other instanceof PqzAnonRagequitTerms) {
            PqzAnonRagequitTerms t = (PqzAnonRagequitTerms) other;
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


