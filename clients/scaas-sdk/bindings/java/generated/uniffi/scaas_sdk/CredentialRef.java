package uniffi.scaas_sdk;

public class CredentialRef {
    private java.lang.String chainProfile;
    private EndpointList list;
    private java.lang.String label;
    private CredentialKind kind;
    private java.lang.String file;
    private java.lang.String env;

    public CredentialRef(
        java.lang.String chainProfile, 
        EndpointList list, 
        java.lang.String label, 
        CredentialKind kind, 
        java.lang.String file, 
        java.lang.String env
    ) {
        
        this.chainProfile = chainProfile;
        
        this.list = list;
        
        this.label = label;
        
        this.kind = kind;
        
        this.file = file;
        
        this.env = env;
    }
    
    public java.lang.String chainProfile() {
        return this.chainProfile;
    }
    
    public EndpointList list() {
        return this.list;
    }
    
    public java.lang.String label() {
        return this.label;
    }
    
    public CredentialKind kind() {
        return this.kind;
    }
    
    public java.lang.String file() {
        return this.file;
    }
    
    public java.lang.String env() {
        return this.env;
    }
    public void setChainProfile(java.lang.String chainProfile) {
        this.chainProfile = chainProfile;
    }
    public void setList(EndpointList list) {
        this.list = list;
    }
    public void setLabel(java.lang.String label) {
        this.label = label;
    }
    public void setKind(CredentialKind kind) {
        this.kind = kind;
    }
    public void setFile(java.lang.String file) {
        this.file = file;
    }
    public void setEnv(java.lang.String env) {
        this.env = env;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof CredentialRef) {
            CredentialRef t = (CredentialRef) other;
            return (
              java.util.Objects.equals(chainProfile, t.chainProfile) && 
              
              java.util.Objects.equals(list, t.list) && 
              
              java.util.Objects.equals(label, t.label) && 
              
              java.util.Objects.equals(kind, t.kind) && 
              
              java.util.Objects.equals(file, t.file) && 
              
              java.util.Objects.equals(env, t.env)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chainProfile);
        result = 31 * result + java.util.Objects.hashCode(list);
        result = 31 * result + java.util.Objects.hashCode(label);
        result = 31 * result + java.util.Objects.hashCode(kind);
        result = 31 * result + java.util.Objects.hashCode(file);
        result = 31 * result + java.util.Objects.hashCode(env);
        return result;
    }

    
    
    

}


