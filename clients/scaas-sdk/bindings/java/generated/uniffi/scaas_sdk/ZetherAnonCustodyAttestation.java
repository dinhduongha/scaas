package uniffi.scaas_sdk;

/**
 * `ZetherPoolCustody` and the member's signature (ZAP-0053): off-chain evidence of who built a record.
 */
public class ZetherAnonCustodyAttestation {
    private java.lang.String msig;
    private java.lang.String member;
    private byte role;
    private java.lang.String recordDigest;
    private java.lang.String signature;

    public ZetherAnonCustodyAttestation(
        java.lang.String msig, 
        java.lang.String member, 
        byte role, 
        java.lang.String recordDigest, 
        java.lang.String signature
    ) {
        
        this.msig = msig;
        
        this.member = member;
        
        this.role = role;
        
        this.recordDigest = recordDigest;
        
        this.signature = signature;
    }
    
    public java.lang.String msig() {
        return this.msig;
    }
    
    public java.lang.String member() {
        return this.member;
    }
    
    public byte role() {
        return this.role;
    }
    
    public java.lang.String recordDigest() {
        return this.recordDigest;
    }
    
    public java.lang.String signature() {
        return this.signature;
    }
    public void setMsig(java.lang.String msig) {
        this.msig = msig;
    }
    public void setMember(java.lang.String member) {
        this.member = member;
    }
    public void setRole(byte role) {
        this.role = role;
    }
    public void setRecordDigest(java.lang.String recordDigest) {
        this.recordDigest = recordDigest;
    }
    public void setSignature(java.lang.String signature) {
        this.signature = signature;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonCustodyAttestation) {
            ZetherAnonCustodyAttestation t = (ZetherAnonCustodyAttestation) other;
            return (
              java.util.Objects.equals(msig, t.msig) && 
              
              java.util.Objects.equals(member, t.member) && 
              
              role == t.role && 
              
              java.util.Objects.equals(recordDigest, t.recordDigest) && 
              
              java.util.Objects.equals(signature, t.signature)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(msig);
        result = 31 * result + java.util.Objects.hashCode(member);
        result = 31 * result + java.lang.Byte.hashCode(role);
        result = 31 * result + java.util.Objects.hashCode(recordDigest);
        result = 31 * result + java.util.Objects.hashCode(signature);
        return result;
    }

    
    
    

}


