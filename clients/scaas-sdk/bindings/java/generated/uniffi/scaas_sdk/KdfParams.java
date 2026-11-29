package uniffi.scaas_sdk;

public class KdfParams {
    private int mKib;
    private int t;

    public KdfParams(
        int mKib, 
        int t
    ) {
        
        this.mKib = mKib;
        
        this.t = t;
    }
    
    public int mKib() {
        return this.mKib;
    }
    
    public int t() {
        return this.t;
    }
    public void setMKib(int mKib) {
        this.mKib = mKib;
    }
    public void setT(int t) {
        this.t = t;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof KdfParams) {
            KdfParams that = (KdfParams) other;
            return (
              mKib == that.mKib && 
              
              t == that.t
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Integer.hashCode(mKib);
        result = 31 * result + java.lang.Integer.hashCode(t);
        return result;
    }

    
    
    

}


