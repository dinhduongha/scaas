package uniffi.scaas_sdk;

public class Endpoint {
    private EndpointList list;
    private java.lang.String label;
    private java.lang.String url;
    private boolean first;

    public Endpoint(
        EndpointList list, 
        java.lang.String label, 
        java.lang.String url, 
        boolean first
    ) {
        
        this.list = list;
        
        this.label = label;
        
        this.url = url;
        
        this.first = first;
    }
    
    public EndpointList list() {
        return this.list;
    }
    
    public java.lang.String label() {
        return this.label;
    }
    
    public java.lang.String url() {
        return this.url;
    }
    
    public boolean first() {
        return this.first;
    }
    public void setList(EndpointList list) {
        this.list = list;
    }
    public void setLabel(java.lang.String label) {
        this.label = label;
    }
    public void setUrl(java.lang.String url) {
        this.url = url;
    }
    public void setFirst(boolean first) {
        this.first = first;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof Endpoint) {
            Endpoint t = (Endpoint) other;
            return (
              java.util.Objects.equals(list, t.list) && 
              
              java.util.Objects.equals(label, t.label) && 
              
              java.util.Objects.equals(url, t.url) && 
              
              first == t.first
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(list);
        result = 31 * result + java.util.Objects.hashCode(label);
        result = 31 * result + java.util.Objects.hashCode(url);
        result = 31 * result + java.lang.Boolean.hashCode(first);
        return result;
    }

    
    
    

}


