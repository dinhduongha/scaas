package uniffi.scaas_sdk;

/**
 * `zether_anon_custody_check`.
 */
public class ZetherAnonCustodyCheck {
    private java.lang.String seed;
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String msig;
    /**
     * the record this device is asked to approve
     */
    private ZetherAnonCustodyRecord record;
    private ZetherAnonCustodyAttestation attestation;
    /**
     * of a payment KEM version alone: this cosigner approves it, so the attestation is kept, sealed: what a later published
     * request of the version is held to
     */
    private boolean approve;

    public ZetherAnonCustodyCheck(
        java.lang.String seed, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String msig, 
        ZetherAnonCustodyRecord record, 
        ZetherAnonCustodyAttestation attestation, 
        boolean approve
    ) {
        
        this.seed = seed;
        
        this.chain = chain;
        
        this.token = token;
        
        this.msig = msig;
        
        this.record = record;
        
        this.attestation = attestation;
        
        this.approve = approve;
    }
    
    public java.lang.String seed() {
        return this.seed;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String msig() {
        return this.msig;
    }
    
    public ZetherAnonCustodyRecord record() {
        return this.record;
    }
    
    public ZetherAnonCustodyAttestation attestation() {
        return this.attestation;
    }
    
    public boolean approve() {
        return this.approve;
    }
    public void setSeed(java.lang.String seed) {
        this.seed = seed;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setMsig(java.lang.String msig) {
        this.msig = msig;
    }
    public void setRecord(ZetherAnonCustodyRecord record) {
        this.record = record;
    }
    public void setAttestation(ZetherAnonCustodyAttestation attestation) {
        this.attestation = attestation;
    }
    public void setApprove(boolean approve) {
        this.approve = approve;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonCustodyCheck) {
            ZetherAnonCustodyCheck t = (ZetherAnonCustodyCheck) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(msig, t.msig) && 
              
              java.util.Objects.equals(record, t.record) && 
              
              java.util.Objects.equals(attestation, t.attestation) && 
              
              approve == t.approve
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(seed);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(msig);
        result = 31 * result + java.util.Objects.hashCode(record);
        result = 31 * result + java.util.Objects.hashCode(attestation);
        result = 31 * result + java.lang.Boolean.hashCode(approve);
        return result;
    }

    
    
    

}


