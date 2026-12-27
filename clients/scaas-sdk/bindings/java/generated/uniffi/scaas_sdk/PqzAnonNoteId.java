package uniffi.scaas_sdk;

/**
 * A note's identity in its pool (PQP-0112): its deposit's number, or a change's leaf index.
 */
public sealed interface PqzAnonNoteId {
  
  record Deposit(
    java.lang.Long depositNo) implements PqzAnonNoteId {
    
    
    

  }
  
  record Leaf(
    java.lang.Integer index) implements PqzAnonNoteId {
    
    
    

  }
  

  
}

