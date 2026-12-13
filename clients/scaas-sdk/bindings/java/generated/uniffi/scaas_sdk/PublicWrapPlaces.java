package uniffi.scaas_sdk;

/**
 * One kind's three places, `d` = 0, 2, 6: a wrap's address (`0x` + 40 hex), or none.
 */
public class PublicWrapPlaces {
    private java.lang.String d0;
    private java.lang.String d2;
    private java.lang.String d6;

    public PublicWrapPlaces(
        java.lang.String d0, 
        java.lang.String d2, 
        java.lang.String d6
    ) {
        
        this.d0 = d0;
        
        this.d2 = d2;
        
        this.d6 = d6;
    }
    
    public java.lang.String d0() {
        return this.d0;
    }
    
    public java.lang.String d2() {
        return this.d2;
    }
    
    public java.lang.String d6() {
        return this.d6;
    }
    public void setD0(java.lang.String d0) {
        this.d0 = d0;
    }
    public void setD2(java.lang.String d2) {
        this.d2 = d2;
    }
    public void setD6(java.lang.String d6) {
        this.d6 = d6;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PublicWrapPlaces) {
            PublicWrapPlaces t = (PublicWrapPlaces) other;
            return (
              java.util.Objects.equals(d0, t.d0) && 
              
              java.util.Objects.equals(d2, t.d2) && 
              
              java.util.Objects.equals(d6, t.d6)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(d0);
        result = 31 * result + java.util.Objects.hashCode(d2);
        result = 31 * result + java.util.Objects.hashCode(d6);
        return result;
    }

    
    
    

}


