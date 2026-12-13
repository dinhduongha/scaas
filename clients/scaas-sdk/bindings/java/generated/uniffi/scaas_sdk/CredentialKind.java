package uniffi.scaas_sdk;

public sealed interface CredentialKind {
  
  record Bearer() implements CredentialKind {
    
    
    

  }
  
  
  record Hmac() implements CredentialKind {
    
    
    

  }
  
  
  record Header(
    java.lang.String v1) implements CredentialKind {
    
    
    

  }
  

  
}

