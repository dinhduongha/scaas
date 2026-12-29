package uniffi.scaas_sdk;

/**
 * [`Wallet::create_public_wraps`]'s result: one result per `d`, the transactions this call sent (`0x` + 64 hex) and their
 * operations, each written ahead of its broadcast and followed by `Op::state` (CLI-SDK-0009; review Codex C-3).
 */
public class PublicWrapsCreated {
    private WrapKind wrapKind;
    private PublicWrapResult d0;
    private PublicWrapResult d2;
    private PublicWrapResult d6;
    private java.util.List<java.lang.String> sends;
    private java.util.List<java.lang.String> ops;

    public PublicWrapsCreated(
        WrapKind wrapKind, 
        PublicWrapResult d0, 
        PublicWrapResult d2, 
        PublicWrapResult d6, 
        java.util.List<java.lang.String> sends, 
        java.util.List<java.lang.String> ops
    ) {
        
        this.wrapKind = wrapKind;
        
        this.d0 = d0;
        
        this.d2 = d2;
        
        this.d6 = d6;
        
        this.sends = sends;
        
        this.ops = ops;
    }
    
    public WrapKind wrapKind() {
        return this.wrapKind;
    }
    
    public PublicWrapResult d0() {
        return this.d0;
    }
    
    public PublicWrapResult d2() {
        return this.d2;
    }
    
    public PublicWrapResult d6() {
        return this.d6;
    }
    
    public java.util.List<java.lang.String> sends() {
        return this.sends;
    }
    
    public java.util.List<java.lang.String> ops() {
        return this.ops;
    }
    public void setWrapKind(WrapKind wrapKind) {
        this.wrapKind = wrapKind;
    }
    public void setD0(PublicWrapResult d0) {
        this.d0 = d0;
    }
    public void setD2(PublicWrapResult d2) {
        this.d2 = d2;
    }
    public void setD6(PublicWrapResult d6) {
        this.d6 = d6;
    }
    public void setSends(java.util.List<java.lang.String> sends) {
        this.sends = sends;
    }
    public void setOps(java.util.List<java.lang.String> ops) {
        this.ops = ops;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PublicWrapsCreated) {
            PublicWrapsCreated t = (PublicWrapsCreated) other;
            return (
              java.util.Objects.equals(wrapKind, t.wrapKind) && 
              
              java.util.Objects.equals(d0, t.d0) && 
              
              java.util.Objects.equals(d2, t.d2) && 
              
              java.util.Objects.equals(d6, t.d6) && 
              
              java.util.Objects.equals(sends, t.sends) && 
              
              java.util.Objects.equals(ops, t.ops)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(wrapKind);
        result = 31 * result + java.util.Objects.hashCode(d0);
        result = 31 * result + java.util.Objects.hashCode(d2);
        result = 31 * result + java.util.Objects.hashCode(d6);
        result = 31 * result + java.util.Objects.hashCode(sends);
        result = 31 * result + java.util.Objects.hashCode(ops);
        return result;
    }

    
    
    

}


