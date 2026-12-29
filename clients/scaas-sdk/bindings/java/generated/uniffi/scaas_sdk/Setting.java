package uniffi.scaas_sdk;

public sealed interface Setting {
  
  record Caps(
    java.lang.String chain, 
    uniffi.scaas_sdk.Caps caps) implements Setting {
    
    
    

  }
  
  record DefaultChain(
    java.lang.String v1) implements Setting {
    
    
    

  }
  
  record StrictMajority(
    java.lang.String v1) implements Setting {
    
    
    

  }
  
  record Endpoint(
    java.lang.String chain, 
    uniffi.scaas_sdk.EndpointList list, 
    java.lang.String label, 
    java.lang.String host) implements Setting {
    
    
    

  }
  
  record First(
    java.lang.String chain, 
    uniffi.scaas_sdk.EndpointList list, 
    java.lang.String label) implements Setting {
    
    
    

  }
  
  record IdleLock(
    java.lang.Long v1) implements Setting {
    
    
    

  }
  
  record Clipboard() implements Setting {
    
    
    

  }
  
  

  
}

