package uniffi.scaas_sdk;

/**
 * The release data of the Zether pool's proofs (ZAP-0078's Change of 2026-12-09 (b)).
 */
public class ZetherPoolRelease {
    /**
     * where the release's transcript file is, each URL the whole file's own: the first that serves it with the hash below
     */
    private java.util.List<EndpointConfig> transcript;
    /**
     * `POOL_TRANSCRIPT_SHA256`, `0x` + 64 hex
     */
    private java.lang.String transcriptSha256;
    /**
     * the set of `validUntilBlock` offsets of a withdraw on this chain, in blocks (ZAP-0052); `None`:
     * `Limits::pool_valid_blocks`
     */
    private long[] validBlocks;

    public ZetherPoolRelease(
        java.util.List<EndpointConfig> transcript, 
        java.lang.String transcriptSha256, 
        long[] validBlocks
    ) {
        
        this.transcript = transcript;
        
        this.transcriptSha256 = transcriptSha256;
        
        this.validBlocks = validBlocks;
    }
    
    public java.util.List<EndpointConfig> transcript() {
        return this.transcript;
    }
    
    public java.lang.String transcriptSha256() {
        return this.transcriptSha256;
    }
    
    public long[] validBlocks() {
        return this.validBlocks;
    }
    public void setTranscript(java.util.List<EndpointConfig> transcript) {
        this.transcript = transcript;
    }
    public void setTranscriptSha256(java.lang.String transcriptSha256) {
        this.transcriptSha256 = transcriptSha256;
    }
    public void setValidBlocks(long[] validBlocks) {
        this.validBlocks = validBlocks;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherPoolRelease) {
            ZetherPoolRelease t = (ZetherPoolRelease) other;
            return (
              java.util.Objects.equals(transcript, t.transcript) && 
              
              java.util.Objects.equals(transcriptSha256, t.transcriptSha256) && 
              
              java.util.Objects.equals(validBlocks, t.validBlocks)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(transcript);
        result = 31 * result + java.util.Objects.hashCode(transcriptSha256);
        result = 31 * result + java.util.Objects.hashCode(validBlocks);
        return result;
    }

    
    
    

}


