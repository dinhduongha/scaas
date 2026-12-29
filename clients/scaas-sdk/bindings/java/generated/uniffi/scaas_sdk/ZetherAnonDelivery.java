package uniffi.scaas_sdk;

/**
 * A deposit's delivery record (ZAP-0055), its named fields; every one empty and `kem_scheme` 0: none is written.
 */
public class ZetherAnonDelivery {
    private byte kemScheme;
    private java.lang.String kemCt;
    private java.lang.String sealedNote;
    private java.lang.String creatorMemo;

    public ZetherAnonDelivery(
        byte kemScheme, 
        java.lang.String kemCt, 
        java.lang.String sealedNote, 
        java.lang.String creatorMemo
    ) {
        
        this.kemScheme = kemScheme;
        
        this.kemCt = kemCt;
        
        this.sealedNote = sealedNote;
        
        this.creatorMemo = creatorMemo;
    }
    
    public byte kemScheme() {
        return this.kemScheme;
    }
    
    public java.lang.String kemCt() {
        return this.kemCt;
    }
    
    public java.lang.String sealedNote() {
        return this.sealedNote;
    }
    
    public java.lang.String creatorMemo() {
        return this.creatorMemo;
    }
    public void setKemScheme(byte kemScheme) {
        this.kemScheme = kemScheme;
    }
    public void setKemCt(java.lang.String kemCt) {
        this.kemCt = kemCt;
    }
    public void setSealedNote(java.lang.String sealedNote) {
        this.sealedNote = sealedNote;
    }
    public void setCreatorMemo(java.lang.String creatorMemo) {
        this.creatorMemo = creatorMemo;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonDelivery) {
            ZetherAnonDelivery t = (ZetherAnonDelivery) other;
            return (
              kemScheme == t.kemScheme && 
              
              java.util.Objects.equals(kemCt, t.kemCt) && 
              
              java.util.Objects.equals(sealedNote, t.sealedNote) && 
              
              java.util.Objects.equals(creatorMemo, t.creatorMemo)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Byte.hashCode(kemScheme);
        result = 31 * result + java.util.Objects.hashCode(kemCt);
        result = 31 * result + java.util.Objects.hashCode(sealedNote);
        result = 31 * result + java.util.Objects.hashCode(creatorMemo);
        return result;
    }

    
    
    

}


