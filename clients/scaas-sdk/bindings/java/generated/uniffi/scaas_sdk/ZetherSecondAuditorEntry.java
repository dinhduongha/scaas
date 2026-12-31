package uniffi.scaas_sdk;

/**
 * One entry of the list, by its public words.
 */
public class ZetherSecondAuditorEntry {
    /**
     * its position in the list
     */
    private long index;
    private java.lang.String entryRef;
    private ZetherSecondAuditorForm form;
    /**
     * the payment's legs, of which the auditor may have a copy of the first alone
     */
    private int legs;
    /**
     * the token's own auditor has its copy too
     */
    private boolean stateCopy;
    /**
     * the block the payment landed in
     */
    private long landedBlock;

    public ZetherSecondAuditorEntry(
        long index, 
        java.lang.String entryRef, 
        ZetherSecondAuditorForm form, 
        int legs, 
        boolean stateCopy, 
        long landedBlock
    ) {
        
        this.index = index;
        
        this.entryRef = entryRef;
        
        this.form = form;
        
        this.legs = legs;
        
        this.stateCopy = stateCopy;
        
        this.landedBlock = landedBlock;
    }
    
    public long index() {
        return this.index;
    }
    
    public java.lang.String entryRef() {
        return this.entryRef;
    }
    
    public ZetherSecondAuditorForm form() {
        return this.form;
    }
    
    public int legs() {
        return this.legs;
    }
    
    public boolean stateCopy() {
        return this.stateCopy;
    }
    
    public long landedBlock() {
        return this.landedBlock;
    }
    public void setIndex(long index) {
        this.index = index;
    }
    public void setEntryRef(java.lang.String entryRef) {
        this.entryRef = entryRef;
    }
    public void setForm(ZetherSecondAuditorForm form) {
        this.form = form;
    }
    public void setLegs(int legs) {
        this.legs = legs;
    }
    public void setStateCopy(boolean stateCopy) {
        this.stateCopy = stateCopy;
    }
    public void setLandedBlock(long landedBlock) {
        this.landedBlock = landedBlock;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherSecondAuditorEntry) {
            ZetherSecondAuditorEntry t = (ZetherSecondAuditorEntry) other;
            return (
              index == t.index && 
              
              java.util.Objects.equals(entryRef, t.entryRef) && 
              
              java.util.Objects.equals(form, t.form) && 
              
              legs == t.legs && 
              
              stateCopy == t.stateCopy && 
              
              landedBlock == t.landedBlock
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(index);
        result = 31 * result + java.util.Objects.hashCode(entryRef);
        result = 31 * result + java.util.Objects.hashCode(form);
        result = 31 * result + java.lang.Integer.hashCode(legs);
        result = 31 * result + java.lang.Boolean.hashCode(stateCopy);
        result = 31 * result + java.lang.Long.hashCode(landedBlock);
        return result;
    }

    
    
    

}


