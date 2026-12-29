package uniffi.scaas_sdk;

/**
 * Which live note a call means, or a note an event tells of.
 */
public sealed interface ZetherAnonNoteRef {
  
    /**
     * [`ZetherAnonNote::root`]
     */
  record Root(
    java.lang.Long root) implements ZetherAnonNoteRef {
    
    
    

  }
  
    /**
     * the only live note of a label, `0x` + 64 hex
     */
  record Label(
    java.lang.String label) implements ZetherAnonNoteRef {
    
    
    

  }
  

  
}

