package uniffi.scaas_sdk;

/**
 * What [`super::Confidential::zether_payment_auditors`] resolves: a payment from `from_ua` to `to_uas`, its two options as on
 * [`ZetherTransfer`]. Public data, no key.
 */
public class ZetherPaymentAuditors {
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String fromUa;
    private java.util.List<java.lang.String> toUas;
    private ZetherAuditorOf auditorOf;
    private byte auditorCheck;

    public ZetherPaymentAuditors(
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String fromUa, 
        java.util.List<java.lang.String> toUas, 
        ZetherAuditorOf auditorOf, 
        byte auditorCheck
    ) {
        
        this.chain = chain;
        
        this.token = token;
        
        this.fromUa = fromUa;
        
        this.toUas = toUas;
        
        this.auditorOf = auditorOf;
        
        this.auditorCheck = auditorCheck;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String fromUa() {
        return this.fromUa;
    }
    
    public java.util.List<java.lang.String> toUas() {
        return this.toUas;
    }
    
    public ZetherAuditorOf auditorOf() {
        return this.auditorOf;
    }
    
    public byte auditorCheck() {
        return this.auditorCheck;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setFromUa(java.lang.String fromUa) {
        this.fromUa = fromUa;
    }
    public void setToUas(java.util.List<java.lang.String> toUas) {
        this.toUas = toUas;
    }
    public void setAuditorOf(ZetherAuditorOf auditorOf) {
        this.auditorOf = auditorOf;
    }
    public void setAuditorCheck(byte auditorCheck) {
        this.auditorCheck = auditorCheck;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherPaymentAuditors) {
            ZetherPaymentAuditors t = (ZetherPaymentAuditors) other;
            return (
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(fromUa, t.fromUa) && 
              
              java.util.Objects.equals(toUas, t.toUas) && 
              
              java.util.Objects.equals(auditorOf, t.auditorOf) && 
              
              auditorCheck == t.auditorCheck
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(fromUa);
        result = 31 * result + java.util.Objects.hashCode(toUas);
        result = 31 * result + java.util.Objects.hashCode(auditorOf);
        result = 31 * result + java.lang.Byte.hashCode(auditorCheck);
        return result;
    }

    
    
    

}


