package uniffi.scaas_sdk;

/**
 * `pqz_anon_exclude`: a deposit taken out of the association set, for good.
 */
public class PqzAnonExclude {
    /**
     * the holder of `FREEZE` on the token: an `msig` UA by its slots or another UA's key, by the router; a native EVM key,
     * which sends the call itself
     */
    private KeyRef key;
    private java.lang.String chain;
    private java.lang.String token;
    private long depositNo;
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

    public PqzAnonExclude(
        KeyRef key, 
        java.lang.String chain, 
        java.lang.String token, 
        long depositNo, 
        java.lang.String reference, 
        java.lang.String batch, 
        Envelope envelope
    ) {
        
        this.key = key;
        
        this.chain = chain;
        
        this.token = token;
        
        this.depositNo = depositNo;
        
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
    
    public long depositNo() {
        return this.depositNo;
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
    public void setDepositNo(long depositNo) {
        this.depositNo = depositNo;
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
        if (other instanceof PqzAnonExclude) {
            PqzAnonExclude t = (PqzAnonExclude) other;
            return (
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              depositNo == t.depositNo && 
              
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
        result = 31 * result + java.lang.Long.hashCode(depositNo);
        result = 31 * result + java.util.Objects.hashCode(reference);
        result = 31 * result + java.util.Objects.hashCode(batch);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        return result;
    }

    
    
    

}


