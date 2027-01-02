package uniffi.scaas_sdk;

/**
 * Operations: quote, submit, follow (spec §13).
 */
public interface OpInterface {
    public java.util.concurrent.CompletableFuture<BlsMultiPart> blsMultiPart(Prepared prepared, KeyRef member) ;
    
    /**
     * Whether `part` is a valid partial of `prepared`'s group on it (`bls12381-multi`, spec §5.4).
     */public boolean blsMultiPartOk(Prepared prepared, BlsMultiPart part);
    
    /**
     * Member `member`'s PoP part for its group's registration.
     */public BlsMultiPart blsMultiPopPart(KeyRef member) throws SdkException;
    
    /**
     * Whether `part` is a valid PoP part of the group `key_data` (`0x` hex).
     */public boolean blsMultiPopPartOk(java.lang.String keyData, BlsMultiPart part);
    public java.util.concurrent.CompletableFuture<java.lang.Long> deadline(java.lang.String op) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> dropUnsent(java.lang.String op) ;
    
    /**
     * The holder's answer to a preview that is not sent, a refused `prepare` included (CLI-SDK-0040).
     */public void endPreview();
    public java.util.concurrent.CompletableFuture<java.lang.Void> followImported(java.lang.String op) ;
    public java.util.concurrent.CompletableFuture<SignedOpBlob> handOff(Prepared prepared) ;
    public java.util.concurrent.CompletableFuture<Prepared> importSigned(SignedOpBlob blob, ImportExpect expect) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> memberSign(Prepared prepared) ;
    public java.util.concurrent.CompletableFuture<SubmitQuote> quote(Prepared prepared, SubmitPath path) ;
    public java.util.concurrent.CompletableFuture<SubmitQuote> quoteRegisterBlsMulti(java.lang.String chain, java.lang.String keyData, KeyRef payer) ;
    public java.util.concurrent.CompletableFuture<SubmitQuote> quoteWithGas(Prepared prepared, SubmitPath path, long gas) ;
    public java.util.concurrent.CompletableFuture<SubmitQuote> raisedQuote(java.lang.String op) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> refusal(java.lang.String op) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> registerBlsMulti(java.lang.String chain, java.lang.String keyData, java.util.List<BlsMultiPart> parts, SubmitQuote quote) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> resend(java.lang.String op, SubmitQuote quote) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> resendImported(java.lang.String op, SubmitQuote quote, ConfirmImportedResign confirm) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> resendLinked(java.lang.String op, SubmitQuote quote, ConfirmPayerLink link, ConfirmImportedResign imported) ;
    public java.util.concurrent.CompletableFuture<java.lang.Integer> resume() ;
    public java.util.concurrent.CompletableFuture<Prepared> revise(java.lang.String op, java.lang.String change, java.lang.String payout, java.lang.String ownAccount, ConfirmPayerLink ownLink) ;
    public java.util.concurrent.CompletableFuture<OpState> state(java.lang.String op) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> submit(Prepared prepared, SubmitQuote quote) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> submitBlsMulti(Prepared prepared, SubmitQuote quote, java.util.List<BlsMultiPart> parts, boolean surplus) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> submitBlsMultiLinked(Prepared prepared, SubmitQuote quote, java.util.List<BlsMultiPart> parts, boolean surplus, ConfirmPayerLink link) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> submitLinked(Prepared prepared, SubmitQuote quote, ConfirmPayerLink link) ;
    
}

