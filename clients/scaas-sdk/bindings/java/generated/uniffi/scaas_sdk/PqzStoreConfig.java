package uniffi.scaas_sdk;

/**
 * A store of a signer's requests and results (VS-0036, PQP-0143 point 2). It has no field for a credential: the one built adapter takes
 * none, and a place that carries one is `Argument` at `Sdk::open`.
 */
public class PqzStoreConfig {
    /**
     * its name among the signer's stores: a row keeps it, so it stays
     */
    private java.lang.String name;
    /**
     * `dir`: rows as files in a directory that processes of this machine share
     */
    private java.lang.String adapter;
    /**
     * `dir`: the directory's absolute path
     */
    private java.lang.String place;

    public PqzStoreConfig(
        java.lang.String name, 
        java.lang.String adapter, 
        java.lang.String place
    ) {
        
        this.name = name;
        
        this.adapter = adapter;
        
        this.place = place;
    }
    
    public java.lang.String name() {
        return this.name;
    }
    
    public java.lang.String adapter() {
        return this.adapter;
    }
    
    public java.lang.String place() {
        return this.place;
    }
    public void setName(java.lang.String name) {
        this.name = name;
    }
    public void setAdapter(java.lang.String adapter) {
        this.adapter = adapter;
    }
    public void setPlace(java.lang.String place) {
        this.place = place;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzStoreConfig) {
            PqzStoreConfig t = (PqzStoreConfig) other;
            return (
              java.util.Objects.equals(name, t.name) && 
              
              java.util.Objects.equals(adapter, t.adapter) && 
              
              java.util.Objects.equals(place, t.place)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(name);
        result = 31 * result + java.util.Objects.hashCode(adapter);
        result = 31 * result + java.util.Objects.hashCode(place);
        return result;
    }

    
    
    

}


