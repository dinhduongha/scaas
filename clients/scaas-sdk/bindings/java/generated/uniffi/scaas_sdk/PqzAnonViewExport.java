package uniffi.scaas_sdk;

/**
 * What the user is shown of an export before its bytes are given out (PQP-0114's view-key row).
 */
public class PqzAnonViewExport {
    /**
     * all 32 bytes, which the importing device shows too
     */
    private java.lang.String check;
    /**
     * `scaas-ua`'s terms as JSON text, fields alone: the tier, the scope, the version and the dedications. The client puts the rest
     * of PQP-0114's view-key row in words: what a key of this tier reads, that it cannot be revoked, that two devices that issue
     * under one version can hand out one address, and for one version the point it was dedicated at and the versions before it
     */
    private java.lang.String terms;
    /**
     * what the publication of a payment KEM version decides about these bytes
     */
    private java.util.List<java.lang.String> lines;

    public PqzAnonViewExport(
        java.lang.String check, 
        java.lang.String terms, 
        java.util.List<java.lang.String> lines
    ) {
        
        this.check = check;
        
        this.terms = terms;
        
        this.lines = lines;
    }
    
    public java.lang.String check() {
        return this.check;
    }
    
    public java.lang.String terms() {
        return this.terms;
    }
    
    public java.util.List<java.lang.String> lines() {
        return this.lines;
    }
    public void setCheck(java.lang.String check) {
        this.check = check;
    }
    public void setTerms(java.lang.String terms) {
        this.terms = terms;
    }
    public void setLines(java.util.List<java.lang.String> lines) {
        this.lines = lines;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonViewExport) {
            PqzAnonViewExport t = (PqzAnonViewExport) other;
            return (
              java.util.Objects.equals(check, t.check) && 
              
              java.util.Objects.equals(terms, t.terms) && 
              
              java.util.Objects.equals(lines, t.lines)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(check);
        result = 31 * result + java.util.Objects.hashCode(terms);
        result = 31 * result + java.util.Objects.hashCode(lines);
        return result;
    }

    
    
    

}


