package uniffi.scaas_sdk;

/**
 * The SDK's caps and queues (spec §4). The fee caps are the app's to set for its chains; the defaults below are a floor
 * against a runaway quote, never a value assumed of a chain.
 */
public class Limits {
    /**
     * decimal wei
     */
    private java.lang.String maxFeePerGas;
    /**
     * the total cap of a transaction's gas limit, regular + EIP-8037 state gas (ARCH-POS-0033): `None` the chain's block gas
     * limit (66 % of it where a rule names the block share: a registry write's step, a group registration); a value lowers it
     */
    private java.lang.Long maxGas;
    /**
     * the cap of a transaction's regular gas (ARCH-POS-0033): `None` the chain profile's `tx_gas_cap` (none where it names
     * none); a value lowers it
     */
    private java.lang.Long maxRegularGas;
    /**
     * decimal wei
     */
    private java.lang.String maxCost;
    private long watchPollMs;
    /**
     * accounts × chains × tokens per poll
     */
    private int maxWatch;
    /**
     * scrypt, Argon2id, proofs, slow key generation at once
     */
    private int maxConcurrentHeavy;
    /**
     * the longest an operation's `validUntil` may lie ahead of the SDK's clock, in seconds (the signing check's window), where
     * a chain profile names none
     */
    private long maxValidSecs;
    private int eventQueue;
    /**
     * how long a terminal operation row stays in `sdk.state` after it ended, in seconds (default 90 days); a non-terminal row
     * is never pruned (owner 2026-11-19, T13b ruling 2)
     */
    private long stateRetentionSecs;
    /**
     * the most a family's native transaction may cost its payer, per chain profile, as a decimal string in the chain's
     * smallest unit (spec §27.5 (e): fee + storage + forward; plan T41): never from an endpoint. A chain without its row
     * spends nothing natively (`FeeAboveCap`: fail closed). EVM's self-relay keeps `max_cost`
     */
    private java.util.List<NativeCap> maxNativeCost;
    /**
     * the set of `validUntilBlock` offsets of a pool withdraw, in blocks from the current one (ZAP-0052; owner 2026-12-24): a
     * withdraw names one of them, never a block of its own. `ZetherPoolRelease::valid_blocks` of a chain profile overrides the set
     */
    private long[] poolValidBlocks;
    /**
     * how long past the chain head's time a PQZ verdict must still be valid to be attached or sent, in seconds (OPL-0003;
     * owner 2026-12-09, default 180): the block that includes the transaction is later than the head
     */
    private long verdictMarginSecs;

    public Limits(
        java.lang.String maxFeePerGas, 
        java.lang.Long maxGas, 
        java.lang.Long maxRegularGas, 
        java.lang.String maxCost, 
        long watchPollMs, 
        int maxWatch, 
        int maxConcurrentHeavy, 
        long maxValidSecs, 
        int eventQueue, 
        long stateRetentionSecs, 
        java.util.List<NativeCap> maxNativeCost, 
        long[] poolValidBlocks, 
        long verdictMarginSecs
    ) {
        
        this.maxFeePerGas = maxFeePerGas;
        
        this.maxGas = maxGas;
        
        this.maxRegularGas = maxRegularGas;
        
        this.maxCost = maxCost;
        
        this.watchPollMs = watchPollMs;
        
        this.maxWatch = maxWatch;
        
        this.maxConcurrentHeavy = maxConcurrentHeavy;
        
        this.maxValidSecs = maxValidSecs;
        
        this.eventQueue = eventQueue;
        
        this.stateRetentionSecs = stateRetentionSecs;
        
        this.maxNativeCost = maxNativeCost;
        
        this.poolValidBlocks = poolValidBlocks;
        
        this.verdictMarginSecs = verdictMarginSecs;
    }
    
    public java.lang.String maxFeePerGas() {
        return this.maxFeePerGas;
    }
    
    public java.lang.Long maxGas() {
        return this.maxGas;
    }
    
    public java.lang.Long maxRegularGas() {
        return this.maxRegularGas;
    }
    
    public java.lang.String maxCost() {
        return this.maxCost;
    }
    
    public long watchPollMs() {
        return this.watchPollMs;
    }
    
    public int maxWatch() {
        return this.maxWatch;
    }
    
    public int maxConcurrentHeavy() {
        return this.maxConcurrentHeavy;
    }
    
    public long maxValidSecs() {
        return this.maxValidSecs;
    }
    
    public int eventQueue() {
        return this.eventQueue;
    }
    
    public long stateRetentionSecs() {
        return this.stateRetentionSecs;
    }
    
    public java.util.List<NativeCap> maxNativeCost() {
        return this.maxNativeCost;
    }
    
    public long[] poolValidBlocks() {
        return this.poolValidBlocks;
    }
    
    public long verdictMarginSecs() {
        return this.verdictMarginSecs;
    }
    public void setMaxFeePerGas(java.lang.String maxFeePerGas) {
        this.maxFeePerGas = maxFeePerGas;
    }
    public void setMaxGas(java.lang.Long maxGas) {
        this.maxGas = maxGas;
    }
    public void setMaxRegularGas(java.lang.Long maxRegularGas) {
        this.maxRegularGas = maxRegularGas;
    }
    public void setMaxCost(java.lang.String maxCost) {
        this.maxCost = maxCost;
    }
    public void setWatchPollMs(long watchPollMs) {
        this.watchPollMs = watchPollMs;
    }
    public void setMaxWatch(int maxWatch) {
        this.maxWatch = maxWatch;
    }
    public void setMaxConcurrentHeavy(int maxConcurrentHeavy) {
        this.maxConcurrentHeavy = maxConcurrentHeavy;
    }
    public void setMaxValidSecs(long maxValidSecs) {
        this.maxValidSecs = maxValidSecs;
    }
    public void setEventQueue(int eventQueue) {
        this.eventQueue = eventQueue;
    }
    public void setStateRetentionSecs(long stateRetentionSecs) {
        this.stateRetentionSecs = stateRetentionSecs;
    }
    public void setMaxNativeCost(java.util.List<NativeCap> maxNativeCost) {
        this.maxNativeCost = maxNativeCost;
    }
    public void setPoolValidBlocks(long[] poolValidBlocks) {
        this.poolValidBlocks = poolValidBlocks;
    }
    public void setVerdictMarginSecs(long verdictMarginSecs) {
        this.verdictMarginSecs = verdictMarginSecs;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof Limits) {
            Limits t = (Limits) other;
            return (
              java.util.Objects.equals(maxFeePerGas, t.maxFeePerGas) && 
              
              java.util.Objects.equals(maxGas, t.maxGas) && 
              
              java.util.Objects.equals(maxRegularGas, t.maxRegularGas) && 
              
              java.util.Objects.equals(maxCost, t.maxCost) && 
              
              watchPollMs == t.watchPollMs && 
              
              maxWatch == t.maxWatch && 
              
              maxConcurrentHeavy == t.maxConcurrentHeavy && 
              
              maxValidSecs == t.maxValidSecs && 
              
              eventQueue == t.eventQueue && 
              
              stateRetentionSecs == t.stateRetentionSecs && 
              
              java.util.Objects.equals(maxNativeCost, t.maxNativeCost) && 
              
              java.util.Objects.equals(poolValidBlocks, t.poolValidBlocks) && 
              
              verdictMarginSecs == t.verdictMarginSecs
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(maxFeePerGas);
        result = 31 * result + java.util.Objects.hashCode(maxGas);
        result = 31 * result + java.util.Objects.hashCode(maxRegularGas);
        result = 31 * result + java.util.Objects.hashCode(maxCost);
        result = 31 * result + java.lang.Long.hashCode(watchPollMs);
        result = 31 * result + java.lang.Integer.hashCode(maxWatch);
        result = 31 * result + java.lang.Integer.hashCode(maxConcurrentHeavy);
        result = 31 * result + java.lang.Long.hashCode(maxValidSecs);
        result = 31 * result + java.lang.Integer.hashCode(eventQueue);
        result = 31 * result + java.lang.Long.hashCode(stateRetentionSecs);
        result = 31 * result + java.util.Objects.hashCode(maxNativeCost);
        result = 31 * result + java.util.Objects.hashCode(poolValidBlocks);
        result = 31 * result + java.lang.Long.hashCode(verdictMarginSecs);
        return result;
    }

    
    
    

}


