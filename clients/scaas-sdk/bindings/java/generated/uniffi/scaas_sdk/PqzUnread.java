package uniffi.scaas_sdk;


/**
 * Why a credit has no amount.
 */

public enum PqzUnread {
    /**
     * it does not open with this UA's key of the version
     */
  NOT_OPENED,
    /**
     * this SDK opens no credit of such a token: one with the sealed opening or the shared key
     * ([`super::Confidential::pqz_balance`] refuses it too)
     */
  NO_READER;

  
  
  

}


