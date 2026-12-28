package uniffi.scaas_sdk;

/**
 * A gateway a relayer-bound pool entry may go through, as it announces itself now.
 */
public class ZetherAnonRelayer {
    /**
     * its index in the chain profile's list
     */
    private int gateway;
    /**
     * the native id it is paid at (`0x` + 64 hex; zero: it takes no fee)
     */
    private java.lang.String relayer;
    private java.lang.String fee;

    public ZetherAnonRelayer(
        int gateway, 
        java.lang.String relayer, 
        java.lang.String fee
    ) {
        
        this.gateway = gateway;
        
        this.relayer = relayer;
        
        this.fee = fee;
    }
    
    public int gateway() {
        return this.gateway;
    }
    
    public java.lang.String relayer() {
        return this.relayer;
    }
    
    public java.lang.String fee() {
        return this.fee;
    }
    public void setGateway(int gateway) {
        this.gateway = gateway;
    }
    public void setRelayer(java.lang.String relayer) {
        this.relayer = relayer;
    }
    public void setFee(java.lang.String fee) {
        this.fee = fee;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonRelayer) {
            ZetherAnonRelayer t = (ZetherAnonRelayer) other;
            return (
              gateway == t.gateway && 
              
              java.util.Objects.equals(relayer, t.relayer) && 
              
              java.util.Objects.equals(fee, t.fee)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Integer.hashCode(gateway);
        result = 31 * result + java.util.Objects.hashCode(relayer);
        result = 31 * result + java.util.Objects.hashCode(fee);
        return result;
    }

    
    
    

}


