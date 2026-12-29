package uniffi.scaas_sdk;


/**
 * A warning shown before value moves into a wrap; none refuses.
 */

public enum PublicWrapWarning {
    /**
     * the wrap's release is deprecated: it keeps its address, and only a new factory generation makes another
     */
  RELEASE_DEPRECATED,
    /**
     * the wrap's leg is not `10^(D − d)` for the underlying's `decimals()` now: never shown as "the `d` wrap" of it
     */
  RATE_MISMATCH;

  
  
  

}


