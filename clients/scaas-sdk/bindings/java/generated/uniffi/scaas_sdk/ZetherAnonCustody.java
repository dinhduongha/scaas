package uniffi.scaas_sdk;

/**
 * What a cosigner is shown before it approves.
 */
public class ZetherAnonCustody {
    private byte role;
    /**
     * the attested member's id. None: the version's member is not verified, and nothing may be approved
     */
    private java.lang.String member;
    /**
     * of a deposit: the payee the member attested; none: the group itself
     */
    private java.lang.String payee;
    private ZetherAnonCustodian spends;
    private ZetherAnonCustodian recovers;
    private ZetherAnonCustodian ragequits;

    public ZetherAnonCustody(
        byte role, 
        java.lang.String member, 
        java.lang.String payee, 
        ZetherAnonCustodian spends, 
        ZetherAnonCustodian recovers, 
        ZetherAnonCustodian ragequits
    ) {
        
        this.role = role;
        
        this.member = member;
        
        this.payee = payee;
        
        this.spends = spends;
        
        this.recovers = recovers;
        
        this.ragequits = ragequits;
    }
    
    public byte role() {
        return this.role;
    }
    
    public java.lang.String member() {
        return this.member;
    }
    
    public java.lang.String payee() {
        return this.payee;
    }
    
    public ZetherAnonCustodian spends() {
        return this.spends;
    }
    
    public ZetherAnonCustodian recovers() {
        return this.recovers;
    }
    
    public ZetherAnonCustodian ragequits() {
        return this.ragequits;
    }
    public void setRole(byte role) {
        this.role = role;
    }
    public void setMember(java.lang.String member) {
        this.member = member;
    }
    public void setPayee(java.lang.String payee) {
        this.payee = payee;
    }
    public void setSpends(ZetherAnonCustodian spends) {
        this.spends = spends;
    }
    public void setRecovers(ZetherAnonCustodian recovers) {
        this.recovers = recovers;
    }
    public void setRagequits(ZetherAnonCustodian ragequits) {
        this.ragequits = ragequits;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonCustody) {
            ZetherAnonCustody t = (ZetherAnonCustody) other;
            return (
              role == t.role && 
              
              java.util.Objects.equals(member, t.member) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(spends, t.spends) && 
              
              java.util.Objects.equals(recovers, t.recovers) && 
              
              java.util.Objects.equals(ragequits, t.ragequits)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Byte.hashCode(role);
        result = 31 * result + java.util.Objects.hashCode(member);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(spends);
        result = 31 * result + java.util.Objects.hashCode(recovers);
        result = 31 * result + java.util.Objects.hashCode(ragequits);
        return result;
    }

    
    
    

}


