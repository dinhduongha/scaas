package uniffi.scaas_sdk;

/**
 * The payee's signature over an invoice's fields, by a key of its own.
 */
public class InvoiceSigned {
    /**
     * the key's kind
     */
    private short kind;
    /**
     * the public key and the signature, `0x` hex
     */
    private java.lang.String key;
    private java.lang.String signature;

    public InvoiceSigned(
        short kind, 
        java.lang.String key, 
        java.lang.String signature
    ) {
        
        this.kind = kind;
        
        this.key = key;
        
        this.signature = signature;
    }
    
    public short kind() {
        return this.kind;
    }
    
    public java.lang.String key() {
        return this.key;
    }
    
    public java.lang.String signature() {
        return this.signature;
    }
    public void setKind(short kind) {
        this.kind = kind;
    }
    public void setKey(java.lang.String key) {
        this.key = key;
    }
    public void setSignature(java.lang.String signature) {
        this.signature = signature;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof InvoiceSigned) {
            InvoiceSigned t = (InvoiceSigned) other;
            return (
              kind == t.kind && 
              
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(signature, t.signature)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Short.hashCode(kind);
        result = 31 * result + java.util.Objects.hashCode(key);
        result = 31 * result + java.util.Objects.hashCode(signature);
        return result;
    }

    
    
    

}


