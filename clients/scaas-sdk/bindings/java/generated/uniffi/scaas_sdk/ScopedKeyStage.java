package uniffi.scaas_sdk;


/**
 * Where a scoped key's registration is.
 */

public enum ScopedKeyStage {
    /**
     * its record is not on the chain at a final block: the first write is to be posted
     */
  RECORD,
    /**
     * its record is: the second write is to be posted
     */
  PROOF,
    /**
     * both are
     */
  LANDED,
    /**
     * the first write's last block is final without its record
     */
  EXPIRED,
    /**
     * another record holds this version
     */
  SUPERSEDED;

  
  
  

}


