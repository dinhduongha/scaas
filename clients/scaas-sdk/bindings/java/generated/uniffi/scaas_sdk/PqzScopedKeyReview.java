package uniffi.scaas_sdk;

/**
 * A scoped key's registration as the holder is shown it: what the signature is over, who has to post the writes, and what the key's
 * exposure means where it has one. The signing takes it back as it was shown.
 */
public class PqzScopedKeyReview {
    private java.util.List<ReviewField> fields;

    public PqzScopedKeyReview(
        java.util.List<ReviewField> fields
    ) {
        
        this.fields = fields;
    }
    
    public java.util.List<ReviewField> fields() {
        return this.fields;
    }
    public void setFields(java.util.List<ReviewField> fields) {
        this.fields = fields;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzScopedKeyReview) {
            PqzScopedKeyReview t = (PqzScopedKeyReview) other;
            return (
              java.util.Objects.equals(fields, t.fields)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(fields);
        return result;
    }

    
    
    

}


