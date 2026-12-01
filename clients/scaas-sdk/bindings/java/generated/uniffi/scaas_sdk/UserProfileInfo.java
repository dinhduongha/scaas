package uniffi.scaas_sdk;

public class UserProfileInfo {
    private java.lang.String id;
    private java.lang.String name;
    private boolean _protected;
    private boolean hidden;

    public UserProfileInfo(
        java.lang.String id, 
        java.lang.String name, 
        boolean _protected, 
        boolean hidden
    ) {
        
        this.id = id;
        
        this.name = name;
        
        this._protected = _protected;
        
        this.hidden = hidden;
    }
    
    public java.lang.String id() {
        return this.id;
    }
    
    public java.lang.String name() {
        return this.name;
    }
    
    public boolean _protected() {
        return this._protected;
    }
    
    public boolean hidden() {
        return this.hidden;
    }
    public void setId(java.lang.String id) {
        this.id = id;
    }
    public void setName(java.lang.String name) {
        this.name = name;
    }
    public void setProtected(boolean _protected) {
        this._protected = _protected;
    }
    public void setHidden(boolean hidden) {
        this.hidden = hidden;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof UserProfileInfo) {
            UserProfileInfo t = (UserProfileInfo) other;
            return (
              java.util.Objects.equals(id, t.id) && 
              
              java.util.Objects.equals(name, t.name) && 
              
              _protected == t._protected && 
              
              hidden == t.hidden
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(id);
        result = 31 * result + java.util.Objects.hashCode(name);
        result = 31 * result + java.lang.Boolean.hashCode(_protected);
        result = 31 * result + java.lang.Boolean.hashCode(hidden);
        return result;
    }

    
    
    

}


