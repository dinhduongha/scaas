package uniffi.scaas_sdk;

/**
 * A receive call planned and not signed: an opaque value of this process, submitted once.
 */
public interface AnonReceiveInterface {
    public AnonReceiveCall call();
    
    /**
     * The id its steps' owed record is kept under.
     */public java.lang.String group();
    
    /**
     * The rows of the registry write the first step sends.
     */public java.util.List<ReviewField> review();
    
    /**
     * The steps left, the first the one a submit signs.
     */public java.util.List<AnonReceiveStep> steps();
    public java.util.List<AnonReceiveTerm> terms();
    
}

