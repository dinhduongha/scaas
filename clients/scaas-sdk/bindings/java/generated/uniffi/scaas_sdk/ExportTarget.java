package uniffi.scaas_sdk;

/**
 * Where an export goes (spec §10.1): a new file at a path (native); the share sheet of mobile and wasm is wave 2.
 */
public sealed interface ExportTarget {
  
  record Path(
    java.lang.String v1) implements ExportTarget {
    
    
    

  }
  

  
}

