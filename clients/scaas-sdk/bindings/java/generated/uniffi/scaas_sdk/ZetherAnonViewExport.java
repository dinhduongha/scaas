package uniffi.scaas_sdk;

/**
 * What the user is shown of an export before its bytes are given out (ZAP-0075's view-key row).
 */
public class ZetherAnonViewExport {
    private ZetherAnonViewScope scope;
    /**
     * all 32 bytes, which the importing device shows too
     */
    private java.lang.String check;
    /**
     * the importing device may issue payment requests; false: it watches alone
     */
    private boolean issues;
    /**
     * what each registered version is for, a shared or a full key's (none for one version's)
     */
    private java.util.List<ZetherAnonVersion> versions;
    /**
     * one version's export while it is the last published (ZTX-0004): the key also opens the envelopes of taxed payments to
     * this UA on every other token, until another version is published after it
     */
    private boolean taxedEnvelopes;

    public ZetherAnonViewExport(
        ZetherAnonViewScope scope, 
        java.lang.String check, 
        boolean issues, 
        java.util.List<ZetherAnonVersion> versions, 
        boolean taxedEnvelopes
    ) {
        
        this.scope = scope;
        
        this.check = check;
        
        this.issues = issues;
        
        this.versions = versions;
        
        this.taxedEnvelopes = taxedEnvelopes;
    }
    
    public ZetherAnonViewScope scope() {
        return this.scope;
    }
    
    public java.lang.String check() {
        return this.check;
    }
    
    public boolean issues() {
        return this.issues;
    }
    
    public java.util.List<ZetherAnonVersion> versions() {
        return this.versions;
    }
    
    public boolean taxedEnvelopes() {
        return this.taxedEnvelopes;
    }
    public void setScope(ZetherAnonViewScope scope) {
        this.scope = scope;
    }
    public void setCheck(java.lang.String check) {
        this.check = check;
    }
    public void setIssues(boolean issues) {
        this.issues = issues;
    }
    public void setVersions(java.util.List<ZetherAnonVersion> versions) {
        this.versions = versions;
    }
    public void setTaxedEnvelopes(boolean taxedEnvelopes) {
        this.taxedEnvelopes = taxedEnvelopes;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonViewExport) {
            ZetherAnonViewExport t = (ZetherAnonViewExport) other;
            return (
              java.util.Objects.equals(scope, t.scope) && 
              
              java.util.Objects.equals(check, t.check) && 
              
              issues == t.issues && 
              
              java.util.Objects.equals(versions, t.versions) && 
              
              taxedEnvelopes == t.taxedEnvelopes
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(scope);
        result = 31 * result + java.util.Objects.hashCode(check);
        result = 31 * result + java.lang.Boolean.hashCode(issues);
        result = 31 * result + java.util.Objects.hashCode(versions);
        result = 31 * result + java.lang.Boolean.hashCode(taxedEnvelopes);
        return result;
    }

    
    
    

}


