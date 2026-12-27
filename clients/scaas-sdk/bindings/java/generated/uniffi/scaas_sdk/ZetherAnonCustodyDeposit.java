package uniffi.scaas_sdk;

/**
 * A public deposit of the `msig` as its cosigners are asked to sign it.
 */
public class ZetherAnonCustodyDeposit {
    private java.lang.String denomination;
    /**
     * the payee's five terms, as this device shows them; none: the `msig` itself
     */
    private AnonPayeeTerms payee;
    private long validUntilBlock;
    /**
     * what the building member's wallet made ([`super::Confidential::zether_anon_deposit_propose`])
     */
    private ZetherAnonGroupDeposit built;

    public ZetherAnonCustodyDeposit(
        java.lang.String denomination, 
        AnonPayeeTerms payee, 
        long validUntilBlock, 
        ZetherAnonGroupDeposit built
    ) {
        
        this.denomination = denomination;
        
        this.payee = payee;
        
        this.validUntilBlock = validUntilBlock;
        
        this.built = built;
    }
    
    public java.lang.String denomination() {
        return this.denomination;
    }
    
    public AnonPayeeTerms payee() {
        return this.payee;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public ZetherAnonGroupDeposit built() {
        return this.built;
    }
    public void setDenomination(java.lang.String denomination) {
        this.denomination = denomination;
    }
    public void setPayee(AnonPayeeTerms payee) {
        this.payee = payee;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setBuilt(ZetherAnonGroupDeposit built) {
        this.built = built;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonCustodyDeposit) {
            ZetherAnonCustodyDeposit t = (ZetherAnonCustodyDeposit) other;
            return (
              java.util.Objects.equals(denomination, t.denomination) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(built, t.built)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(denomination);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(built);
        return result;
    }

    
    
    

}


