package uniffi.scaas_sdk;

/**
 * An issued invoice's carrier, in each form the format has for it.
 */
public class InvoiceCarried {
    /**
     * each part's canonical bytes, `0x` hex, in file order: a chat's payment request, or one QR symbol each
     */
    private java.util.List<java.lang.String> parts;
    /**
     * the parts as a `.scaasqr` text, a line each
     */
    private java.lang.String text;
    /**
     * the readable URI; `None`: the format has none for this invoice
     */
    private java.lang.String readable;

    public InvoiceCarried(
        java.util.List<java.lang.String> parts, 
        java.lang.String text, 
        java.lang.String readable
    ) {
        
        this.parts = parts;
        
        this.text = text;
        
        this.readable = readable;
    }
    
    public java.util.List<java.lang.String> parts() {
        return this.parts;
    }
    
    public java.lang.String text() {
        return this.text;
    }
    
    public java.lang.String readable() {
        return this.readable;
    }
    public void setParts(java.util.List<java.lang.String> parts) {
        this.parts = parts;
    }
    public void setText(java.lang.String text) {
        this.text = text;
    }
    public void setReadable(java.lang.String readable) {
        this.readable = readable;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof InvoiceCarried) {
            InvoiceCarried t = (InvoiceCarried) other;
            return (
              java.util.Objects.equals(parts, t.parts) && 
              
              java.util.Objects.equals(text, t.text) && 
              
              java.util.Objects.equals(readable, t.readable)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(parts);
        result = 31 * result + java.util.Objects.hashCode(text);
        result = 31 * result + java.util.Objects.hashCode(readable);
        return result;
    }

    
    
    

}


