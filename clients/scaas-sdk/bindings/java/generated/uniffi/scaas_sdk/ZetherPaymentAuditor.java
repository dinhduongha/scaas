package uniffi.scaas_sdk;

/**
 * One transfer to build: the auditor it names, how it was chosen (`sender:own`, `recipient:shared`, `listed`, …) and its
 * recipients.
 */
public class ZetherPaymentAuditor {
    private java.lang.String auditorUa;
    private java.lang.String chosen;
    private java.util.List<java.lang.String> toUas;

    public ZetherPaymentAuditor(
        java.lang.String auditorUa, 
        java.lang.String chosen, 
        java.util.List<java.lang.String> toUas
    ) {
        
        this.auditorUa = auditorUa;
        
        this.chosen = chosen;
        
        this.toUas = toUas;
    }
    
    public java.lang.String auditorUa() {
        return this.auditorUa;
    }
    
    public java.lang.String chosen() {
        return this.chosen;
    }
    
    public java.util.List<java.lang.String> toUas() {
        return this.toUas;
    }
    public void setAuditorUa(java.lang.String auditorUa) {
        this.auditorUa = auditorUa;
    }
    public void setChosen(java.lang.String chosen) {
        this.chosen = chosen;
    }
    public void setToUas(java.util.List<java.lang.String> toUas) {
        this.toUas = toUas;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherPaymentAuditor) {
            ZetherPaymentAuditor t = (ZetherPaymentAuditor) other;
            return (
              java.util.Objects.equals(auditorUa, t.auditorUa) && 
              
              java.util.Objects.equals(chosen, t.chosen) && 
              
              java.util.Objects.equals(toUas, t.toUas)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(auditorUa);
        result = 31 * result + java.util.Objects.hashCode(chosen);
        result = 31 * result + java.util.Objects.hashCode(toUas);
        return result;
    }

    
    
    

}


