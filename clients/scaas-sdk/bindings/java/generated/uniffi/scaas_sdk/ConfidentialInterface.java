package uniffi.scaas_sdk;

/**
 * Zether and PQZ (spec §9).
 */
public interface ConfidentialInterface {
    public java.util.concurrent.CompletableFuture<PqzBalance> pqzBalance(PqzBalanceRequest r) ;
    public java.util.concurrent.CompletableFuture<PqzBalanceAll> pqzBalanceAll(PqzBalanceRequest r) ;
    public java.util.concurrent.CompletableFuture<InvoiceOffer> pqzInvoiceOffer(java.lang.String chain, java.lang.String buyer, IssuedInvoice invoice) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> pqzTaxConfirm(KeyRef signer, java.lang.String payment, java.lang.String payee, java.lang.String confirm) ;
    public java.util.concurrent.CompletableFuture<PqzTaxReview> pqzTaxFit(PqzTaxPayment r) ;
    public java.util.concurrent.CompletableFuture<java.util.List<TaxReceived>> pqzTaxReceived(PqzTaxReceivedRequest r) ;
    public java.util.concurrent.CompletableFuture<PqzTaxReread> pqzTaxReread(KeyRef signer, java.lang.String payment, java.lang.String payee, java.lang.String feePayee) ;
    public java.util.concurrent.CompletableFuture<TaxSellerMatch> pqzTaxSellerMatch(TaxReceived received, TaxInvoice invoice, TaxOpened opened) ;
    public java.util.concurrent.CompletableFuture<PqzTaxSent> pqzTaxSent(PqzTaxSentRequest r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzPrepareAcc(PqzAccountOp r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzRollOver(PqzAccountOp r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzShield(PqzShield r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzTaxPayment(PqzTaxPayment r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzTransfer(PqzTransfer r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzTransferCompact(PqzTransfer r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzTransferMulti(PqzTransferMulti r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzTransferMultiCompact(PqzTransferMulti r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzUnshield(PqzUnshield r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzUnshieldUnwrap(PqzUnshieldUnwrap r) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzWrapShield(PqzWrapShield r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherOwnerRollOver(ZetherOwnerRollOver r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherOwnerSetMode(ZetherOwnerSetMode r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherRollOver(ZetherRollOver r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherRollOverBatch(ZetherRollOverBatch r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherRollOverSigned(ZetherOwnerRollOver r, OwnerRelay relay) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherSetRollOverMode(ZetherOwnerSetMode r, OwnerRelay relay) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherShield(ZetherShield r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherTaxPayment(ZetherTaxPayment r, java.lang.String confirm) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherTransfer(ZetherTransfer r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherTransferCompact(ZetherTransferMulti r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherTransferMulti(ZetherTransferMulti r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherUnshield(ZetherUnshield r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherUnshieldUnwrap(ZetherUnshieldUnwrap r) ;
    public java.util.concurrent.CompletableFuture<Prepared> prepareZetherWrapShield(ZetherWrapShield r) ;
    public java.util.concurrent.CompletableFuture<Value> requestVerdict(PqzVerdictRequest r) ;
    public java.util.concurrent.CompletableFuture<ZetherBalance> zetherBalance(ZetherBalanceRequest req) ;
    public java.util.concurrent.CompletableFuture<ZetherKeyInfo> zetherKey(java.lang.String seed, int account) ;
    public java.util.concurrent.CompletableFuture<ZetherTaxCredits> zetherTaxCredits(ZetherTaxCreditsRequest r) ;
    public java.util.concurrent.CompletableFuture<IssuedInvoice> zetherTaxInvoice(ZetherTaxInvoiceRequest r) ;
    public java.util.concurrent.CompletableFuture<CheckedInvoice> zetherTaxInvoiceCheck(java.lang.String chain, IssuedInvoice i) ;
    public java.util.concurrent.CompletableFuture<ZetherTaxMatch> zetherTaxMatch(ZetherTaxReceived credit, ZetherTaxMeant meant) ;
    public java.util.concurrent.CompletableFuture<ZetherTaxReview> zetherTaxReview(ZetherTaxPayment r, java.lang.String reported) ;
    public java.util.concurrent.CompletableFuture<ZetherTaxSent> zetherTaxSent(ZetherTaxSentRequest r) ;
    
}

