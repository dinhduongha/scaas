package uniffi.scaas_sdk;

/**
 * What [`Confidential::pqz_anon_custody_attest`] answers.
 */
public class PqzAnonCustodyAttested {
    /**
     * JSON text `{msig, member, role, payee, record}`, `record` the decoded fields this seed rebuilt
     */
    private java.lang.String shown;
    /**
     * once `confirmed` was that text
     */
    private PqzAnonCustodyAttestation attestation;

    public PqzAnonCustodyAttested(
        java.lang.String shown, 
        PqzAnonCustodyAttestation attestation
    ) {
        
        this.shown = shown;
        
        this.attestation = attestation;
    }
    
    public java.lang.String shown() {
        return this.shown;
    }
    
    public PqzAnonCustodyAttestation attestation() {
        return this.attestation;
    }
    public void setShown(java.lang.String shown) {
        this.shown = shown;
    }
    public void setAttestation(PqzAnonCustodyAttestation attestation) {
        this.attestation = attestation;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonCustodyAttested) {
            PqzAnonCustodyAttested t = (PqzAnonCustodyAttested) other;
            return (
              java.util.Objects.equals(shown, t.shown) && 
              
              java.util.Objects.equals(attestation, t.attestation)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(shown);
        result = 31 * result + java.util.Objects.hashCode(attestation);
        return result;
    }

    
    
    

}


