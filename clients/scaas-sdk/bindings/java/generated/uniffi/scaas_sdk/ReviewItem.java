package uniffi.scaas_sdk;

public class ReviewItem {
    private int id;
    private boolean kept;
    private Setting setting;

    public ReviewItem(
        int id, 
        boolean kept, 
        Setting setting
    ) {
        
        this.id = id;
        
        this.kept = kept;
        
        this.setting = setting;
    }
    
    public int id() {
        return this.id;
    }
    
    public boolean kept() {
        return this.kept;
    }
    
    public Setting setting() {
        return this.setting;
    }
    public void setId(int id) {
        this.id = id;
    }
    public void setKept(boolean kept) {
        this.kept = kept;
    }
    public void setSetting(Setting setting) {
        this.setting = setting;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ReviewItem) {
            ReviewItem t = (ReviewItem) other;
            return (
              id == t.id && 
              
              kept == t.kept && 
              
              java.util.Objects.equals(setting, t.setting)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Integer.hashCode(id);
        result = 31 * result + java.lang.Boolean.hashCode(kept);
        result = 31 * result + java.util.Objects.hashCode(setting);
        return result;
    }

    
    
    

}


