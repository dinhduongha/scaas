package uniffi.scaas_sdk;

/**
 * [`Op::resend_imported`]'s confirm (review B-2): the contract a followed imported operation's self-relay calls, with the
 * calldata of the import (its origin "imported"), shown to the user.
 */
public class ConfirmImportedResign {
    private java.lang.String contract;

    public ConfirmImportedResign(
        java.lang.String contract
    ) {
        
        this.contract = contract;
    }
    
    public java.lang.String contract() {
        return this.contract;
    }
    public void setContract(java.lang.String contract) {
        this.contract = contract;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ConfirmImportedResign) {
            ConfirmImportedResign t = (ConfirmImportedResign) other;
            return (
              java.util.Objects.equals(contract, t.contract)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(contract);
        return result;
    }

    
    
    

}


