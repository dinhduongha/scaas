package uniffi.scaas_sdk;

/**
 * `delete`'s name typed again (spec §10), compared by `name_key`.
 */
public class ConfirmDeleteProfile implements AutoCloseable{
    private SecretBytes name;

    public ConfirmDeleteProfile(
        SecretBytes name
    ) {
        
        this.name = name;
    }
    
    public SecretBytes name() {
        return this.name;
    }
    public void setName(SecretBytes name) {
        this.name = name;
    }

    
    @Override
    public void close() {
        
    AutoCloseableHelper.close(
        this.name);
    }
    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ConfirmDeleteProfile) {
            ConfirmDeleteProfile t = (ConfirmDeleteProfile) other;
            return (
              java.util.Objects.equals(name, t.name)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(name);
        return result;
    }

    
    
    

}


