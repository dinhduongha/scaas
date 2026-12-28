package uniffi.scaas_sdk;

/**
 * A step of a receive call, in the order it must land.
 */
public sealed interface AnonReceiveStep {
  
    /**
     * the registry's `setPaymentKemKey` of the version
     */
  record PublishKem(
    java.lang.Long version, 
    java.lang.String kemPkHash) implements AnonReceiveStep {
    
    
    

  }
  
    /**
     * the request given to the payer off chain; nothing sent
     */
  record Request(
    java.lang.Long version, 
    java.lang.Integer k) implements AnonReceiveStep {
    
    
    

  }
  
    /**
     * the registry's `setPaymentRequest` under the version; `kem_pk_hash` zero for one that names no key
     */
  record PublishRequest(
    java.lang.Long version, 
    java.lang.Integer k, 
    java.lang.String kemPkHash) implements AnonReceiveStep {
    
    
    

  }
  

  
}

