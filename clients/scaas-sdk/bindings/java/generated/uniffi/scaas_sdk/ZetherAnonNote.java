package uniffi.scaas_sdk;

/**
 * One line of the pool: its root, its live note (if any) and its state.
 */
public class ZetherAnonNote {
    /**
     * the line's root position, the note's identity in the pool (ZAP-0056's merge key)
     */
    private long root;
    /**
     * the live note's position (none when the line ended or is not followed)
     */
    private java.lang.Long position;
    /**
     * the root deposit's label
     */
    private java.lang.String label;
    /**
     * that label's depositor, `0x` + 64 hex: who can revoke a received `CREATOR` note until it is withdrawn, the token
     * paused or not (ZAP-0059), and who signs the cooperative exit (none: no deposit read has the label)
     */
    private java.lang.String depositor;
    /**
     * the root's value and the live note's
     */
    private ZetherAnonAmount value;
    private ZetherAnonAmount liveValue;
    private ZetherAnonNoteState state;
    private ZetherAnonExit exit;
    /**
     * the payment KEM version a received note was delivered under
     */
    private java.lang.Long kemVersion;

    public ZetherAnonNote(
        long root, 
        java.lang.Long position, 
        java.lang.String label, 
        java.lang.String depositor, 
        ZetherAnonAmount value, 
        ZetherAnonAmount liveValue, 
        ZetherAnonNoteState state, 
        ZetherAnonExit exit, 
        java.lang.Long kemVersion
    ) {
        
        this.root = root;
        
        this.position = position;
        
        this.label = label;
        
        this.depositor = depositor;
        
        this.value = value;
        
        this.liveValue = liveValue;
        
        this.state = state;
        
        this.exit = exit;
        
        this.kemVersion = kemVersion;
    }
    
    public long root() {
        return this.root;
    }
    
    public java.lang.Long position() {
        return this.position;
    }
    
    public java.lang.String label() {
        return this.label;
    }
    
    public java.lang.String depositor() {
        return this.depositor;
    }
    
    public ZetherAnonAmount value() {
        return this.value;
    }
    
    public ZetherAnonAmount liveValue() {
        return this.liveValue;
    }
    
    public ZetherAnonNoteState state() {
        return this.state;
    }
    
    public ZetherAnonExit exit() {
        return this.exit;
    }
    
    public java.lang.Long kemVersion() {
        return this.kemVersion;
    }
    public void setRoot(long root) {
        this.root = root;
    }
    public void setPosition(java.lang.Long position) {
        this.position = position;
    }
    public void setLabel(java.lang.String label) {
        this.label = label;
    }
    public void setDepositor(java.lang.String depositor) {
        this.depositor = depositor;
    }
    public void setValue(ZetherAnonAmount value) {
        this.value = value;
    }
    public void setLiveValue(ZetherAnonAmount liveValue) {
        this.liveValue = liveValue;
    }
    public void setState(ZetherAnonNoteState state) {
        this.state = state;
    }
    public void setExit(ZetherAnonExit exit) {
        this.exit = exit;
    }
    public void setKemVersion(java.lang.Long kemVersion) {
        this.kemVersion = kemVersion;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonNote) {
            ZetherAnonNote t = (ZetherAnonNote) other;
            return (
              root == t.root && 
              
              java.util.Objects.equals(position, t.position) && 
              
              java.util.Objects.equals(label, t.label) && 
              
              java.util.Objects.equals(depositor, t.depositor) && 
              
              java.util.Objects.equals(value, t.value) && 
              
              java.util.Objects.equals(liveValue, t.liveValue) && 
              
              java.util.Objects.equals(state, t.state) && 
              
              java.util.Objects.equals(exit, t.exit) && 
              
              java.util.Objects.equals(kemVersion, t.kemVersion)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(root);
        result = 31 * result + java.util.Objects.hashCode(position);
        result = 31 * result + java.util.Objects.hashCode(label);
        result = 31 * result + java.util.Objects.hashCode(depositor);
        result = 31 * result + java.util.Objects.hashCode(value);
        result = 31 * result + java.util.Objects.hashCode(liveValue);
        result = 31 * result + java.util.Objects.hashCode(state);
        result = 31 * result + java.util.Objects.hashCode(exit);
        result = 31 * result + java.util.Objects.hashCode(kemVersion);
        return result;
    }

    
    
    

}


