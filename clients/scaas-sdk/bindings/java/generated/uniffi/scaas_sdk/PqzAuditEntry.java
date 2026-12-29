package uniffi.scaas_sdk;


/**
 * What an entry is.
 */

public enum PqzAuditEntry {
    /**
     * a transfer to one recipient
     */
  SINGLE,
    /**
     * a transfer in the format of several recipients, decoys among them
     */
  MULTI,
    /**
     * a payment with tax
     */
  TAXED;

  
  
  

}


