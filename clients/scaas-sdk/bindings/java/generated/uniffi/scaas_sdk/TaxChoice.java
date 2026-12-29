package uniffi.scaas_sdk;

/**
 * How the person pays an invoice that leaves it open.
 */
public sealed interface TaxChoice {
  
    /**
     * in the tax class of this id
     */
  record Class(
    java.lang.Byte id) implements TaxChoice {
    
    
    

  }
  
    /**
     * as a confidential transfer without tax, which carries no reference
     */
  record Untaxed() implements TaxChoice {
    
    
    

  }
  
  

  
}

