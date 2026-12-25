package uniffi.scaas_sdk;

/**
 * What the seller knows of the tax paid, in shielded units.
 */
public sealed interface TaxKnown {
  
    /**
     * an exact rate: the proof fixes the tax of the net opened
     */
  record Exact(
    java.lang.Long tax) implements TaxKnown {
    
    
    

  }
  
    /**
     * read by the seller's own opening
     */
  record Opened(
    java.lang.Long tax) implements TaxKnown {
    
    
    

  }
  
    /**
     * within these two, and no more is known: never the invoice's figure
     */
  record Bound(
    java.lang.Long least, 
    java.lang.Long most) implements TaxKnown {
    
    
    

  }
  
    /**
     * the terms of the landing or the net were not read
     */
  record Unknown() implements TaxKnown {
    
    
    

  }
  
  

  
}

