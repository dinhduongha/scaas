package uniffi.scaas_sdk;


/**
 * The sender's auditor choice on a Zether transfer (CTR-ZTH-0042's SDK surface; core-l0 CZT-7, ZP-CZT-2): in JSON `"include"`
 * or `"omit"`. Absent, the token's mode decides: FULL and OPTIONAL include, NONE omits (the bytes of every token before the
 * field). Given, OPTIONAL follows it (`Omit`: the statement's `Y_a = O`, every `C_aud = O`); `Omit` on FULL and `Include` on
 * NONE are `Argument` before any proof. The resolved choice is the review field `auditor`.
 */

public enum ZetherAuditorChoice {
  INCLUDE,
  OMIT;

  
  
  

}


