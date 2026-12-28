package uniffi.scaas_sdk;


/**
 * The act a freeze record's or the pause's latest reference is of.
 */

public enum AdminAct {
  FREEZE,
  UNFREEZE,
    /**
     * a record-backed freeze ended by its order's revocation
     */
  REVOCATION,
  PAUSE,
  UNPAUSE;

  
  
  

}


