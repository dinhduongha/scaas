package uniffi.scaas_sdk;

/**
 * An import's file: a path, or its bytes (at most the file bound, [`scaas_profile::FILE_MAX`]).
 */
public sealed interface ImportSource {
  
  record Path(
    java.lang.String v1) implements ImportSource {
    
    
    

  }
  
  record Bytes(
    byte[] v1) implements ImportSource {
    
    
    

  }
  

  
}

