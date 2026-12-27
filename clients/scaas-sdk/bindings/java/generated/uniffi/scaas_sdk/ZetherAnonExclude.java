package uniffi.scaas_sdk;

/**
 * `zether_anon_exclude`: a deposit's label taken out of the association set, for good.
 */
public class ZetherAnonExclude {
    /**
     * the holder of `FREEZE` on the token: a UA's key or an `msig` UA by its slots, through the router, or a native EVM key,
     * which sends the call itself. Who may be given the role is the token's level (CTR-GOV-0038: any holder, or an `msig` or a
     * contract, or a contract alone); the chain refuses a key that does not hold it
     */
    private KeyRef key;
    private java.lang.String chain;
    private java.lang.String token;
    /**
     * `0x` + 64 hex
     */
    private java.lang.String label;
    /**
     * the issuer's own case reference, `0x` + 64 hex, not zero
     */
    private java.lang.String reference;
    /**
     * the router's lane, decimal; of no use to a native holder, as is `envelope`
     */
    private java.lang.String batch;
    /**
     * no fee: `fee` is 0
     */
    private Envelope envelope;

    public ZetherAnonExclude(
        KeyRef key, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String label, 
        java.lang.String reference, 
        java.lang.String batch, 
        Envelope envelope
    ) {
        
        this.key = key;
        
        this.chain = chain;
        
        this.token = token;
        
        this.label = label;
        
        this.reference = reference;
        
        this.batch = batch;
        
        this.envelope = envelope;
    }
    
    public KeyRef key() {
        return this.key;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String label() {
        return this.label;
    }
    
    public java.lang.String reference() {
        return this.reference;
    }
    
    public java.lang.String batch() {
        return this.batch;
    }
    
    public Envelope envelope() {
        return this.envelope;
    }
    public void setKey(KeyRef key) {
        this.key = key;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setLabel(java.lang.String label) {
        this.label = label;
    }
    public void setReference(java.lang.String reference) {
        this.reference = reference;
    }
    public void setBatch(java.lang.String batch) {
        this.batch = batch;
    }
    public void setEnvelope(Envelope envelope) {
        this.envelope = envelope;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonExclude) {
            ZetherAnonExclude t = (ZetherAnonExclude) other;
            return (
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(label, t.label) && 
              
              java.util.Objects.equals(reference, t.reference) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              java.util.Objects.equals(envelope, t.envelope)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(key);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(label);
        result = 31 * result + java.util.Objects.hashCode(reference);
        result = 31 * result + java.util.Objects.hashCode(batch);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        return result;
    }

    
    
    

}


