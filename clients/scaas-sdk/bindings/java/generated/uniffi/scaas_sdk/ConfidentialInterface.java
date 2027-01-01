package uniffi.scaas_sdk;

/**
 * Zether and PQZ (spec §9).
 */
public interface ConfidentialInterface {
    public java.util.concurrent.CompletableFuture<byte[]> pqzAnonAuditExport(PqzAnonAuditRequest req) ;
    public java.util.concurrent.CompletableFuture<PqzAnonAudit> pqzAnonAuditImport(PqzAnonAuditRequest req, byte[] exported) ;
    public java.util.concurrent.CompletableFuture<PqzAnonAudit> pqzAnonAuditScan(PqzAnonAuditRequest req) ;
    public java.util.concurrent.CompletableFuture<PqzAnonAvailability> pqzAnonAvailability(java.lang.String chain, java.lang.String token) ;
    public java.util.concurrent.CompletableFuture<PqzAnonCustodyAttested> pqzAnonCustodyAttest(PqzAnonCustodyAttest req, PqzAnonViewKey from) ;
    public java.util.concurrent.CompletableFuture<PqzAnonCustody> pqzAnonCustodyCheck(PqzAnonCustodyCheck req, PqzAnonViewKey from) ;
    public java.util.concurrent.CompletableFuture<PqzAnonVersions> pqzAnonDedicationsConfirm(AnonReceiveRequest req, java.util.List<AnonDedication> entries) ;
    public java.util.concurrent.CompletableFuture<PqzAnonStepTwo> pqzAnonDepositComplete(PqzAnonScanRequest req, long depositNo, long validUntilBlock, java.lang.String ownAccount, ConfirmPayerLink ownLink) ;
    public java.util.concurrent.CompletableFuture<Prepared> pqzAnonDepositHidden(PqzAnonDepositHidden req) ;
    public java.util.concurrent.CompletableFuture<PqzAnonGroupDepositHidden> pqzAnonDepositHiddenPropose(PqzAnonDepositHidden req, boolean told, PqzAnonViewKey from) ;
    public java.util.concurrent.CompletableFuture<Prepared> pqzAnonDepositPublic(PqzAnonDepositPublic req) ;
    public java.util.concurrent.CompletableFuture<PqzAnonGroupDepositPublic> pqzAnonDepositPublicPropose(PqzAnonDepositPublic req, boolean told, PqzAnonViewKey from) ;
    public java.util.concurrent.CompletableFuture<PqzAnonNote> pqzAnonImportOpening(PqzAnonScanRequest req, java.lang.String opening) ;
    public java.util.concurrent.CompletableFuture<PqzAnonLinkAgain> pqzAnonLinkProof(PqzAnonScanRequest req, java.lang.String nullifier) ;
    public java.util.concurrent.CompletableFuture<PqzAnonNotes> pqzAnonNotes(PqzAnonScanRequest req) ;
    public java.util.concurrent.CompletableFuture<AnonPayeeTerms> pqzAnonPayeeTerms(java.lang.String chain, java.lang.String token, AnonPayee payee) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> pqzAnonPayoutAttach(java.lang.String op, PqzAnonRequestAuth auth) ;
    public java.util.concurrent.CompletableFuture<PqzAnonRequestAuth> pqzAnonPayoutAuth(PqzAnonScanRequest req, PqzAnonPayoutHandoff handoff, PqzAnonRequestReview review) ;
    public java.util.concurrent.CompletableFuture<PqzAnonPayoutHandoff> pqzAnonPayoutHandoff(java.lang.String op) ;
    public java.util.concurrent.CompletableFuture<PqzAnonRequestReview> pqzAnonPayoutReview(PqzAnonScanRequest req, PqzAnonPayoutHandoff handoff) ;
    public java.util.concurrent.CompletableFuture<AnonReceive> pqzAnonPublishKem(AnonReceiveRequest req) ;
    public java.util.concurrent.CompletableFuture<AnonReceive> pqzAnonPublishRequest(AnonReceiveRequest req) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> pqzAnonPublishedRequest(java.lang.String chain, java.lang.String payee, java.lang.String token) ;
    public java.util.concurrent.CompletableFuture<Prepared> pqzAnonRagequit(PqzAnonRagequit req) ;
    public java.util.concurrent.CompletableFuture<PqzAnonRagequitHandoff> pqzAnonRagequitProve(PqzAnonRagequitProve req) ;
    public java.util.concurrent.CompletableFuture<Prepared> pqzAnonRagequitSign(PqzAnonRagequitSign req) ;
    public java.util.concurrent.CompletableFuture<AnonReceive> pqzAnonReceiveNext(AnonReceiveRequest req, java.lang.String group) ;
    public java.util.concurrent.CompletableFuture<java.util.List<AnonOwed>> pqzAnonReceiveOwed(AnonReceiveRequest req) ;
    public java.util.concurrent.CompletableFuture<SubmitQuote> pqzAnonReceiveQuote(AnonReceive plan) ;
    public java.util.concurrent.CompletableFuture<AnonReceived> pqzAnonReceiveResume(AnonReceiveRequest req, java.lang.String group) ;
    public java.util.concurrent.CompletableFuture<AnonReceived> pqzAnonReceiveSubmit(AnonReceive plan, SubmitQuote quote, java.util.List<AnonReceiveTerm> terms) ;
    public java.util.concurrent.CompletableFuture<PqzAnonNotes> pqzAnonReplay(PqzAnonScanRequest req) ;
    public java.util.concurrent.CompletableFuture<AnonReceive> pqzAnonRequest(AnonReceiveRequest req) ;
    public java.util.concurrent.CompletableFuture<PqzAnonRequestAuth> pqzAnonRequestAuth(PqzAnonScanRequest req, PqzAnonHandoff handoff, PqzAnonRequestReview review) ;
    public java.util.concurrent.CompletableFuture<PqzAnonRequestReview> pqzAnonRequestReview(PqzAnonScanRequest req, PqzAnonHandoff handoff) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> pqzAnonResendOpening(PqzAnonScanRequest req, PqzAnonNoteId at) ;
    public java.util.concurrent.CompletableFuture<PqzAnonNotes> pqzAnonScan(PqzAnonScanRequest req) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> pqzAnonTaxConfirm(PqzAnonScanRequest scan, java.lang.String payment, java.lang.String payee, java.lang.String confirm) ;
    public java.util.concurrent.CompletableFuture<PqzAnonTaxNext> pqzAnonTaxContinue(PqzAnonTaxContinue req) ;
    public java.util.concurrent.CompletableFuture<Prepared> pqzAnonTaxPay(PqzAnonTaxReview review, boolean oneDeposit) ;
    public java.util.concurrent.CompletableFuture<PqzTaxReread> pqzAnonTaxReread(PqzAnonScanRequest scan, java.lang.String payment, java.lang.String payee, java.lang.String feePayee) ;
    public java.util.concurrent.CompletableFuture<PqzAnonTaxReview> pqzAnonTaxReview(PqzAnonTaxPay req) ;
    public java.util.concurrent.CompletableFuture<PqzAnonVersions> pqzAnonVersions(AnonReceiveRequest req) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> pqzAnonViewDedicationsConfirm(PqzAnonViewKey view, java.util.List<AnonDedication> entries) ;
    public java.util.concurrent.CompletableFuture<PqzAnonNote> pqzAnonViewImportOpening(PqzAnonViewKey view, java.lang.String token, java.lang.String opening) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> pqzAnonViewKeyCheckConfirm(PqzAnonViewKey view, java.lang.String check) ;
    public java.util.concurrent.CompletableFuture<SecretBytes> pqzAnonViewKeyExport(PqzAnonViewScope scope, PqzAnonViewKey from, java.lang.String check) ;
    public java.util.concurrent.CompletableFuture<PqzAnonViewKey> pqzAnonViewKeyImport(SecretBytes bytes, PqzAnonViewScope scope, boolean told) ;
    
    /**
     * The notice to show before an import of `scope`'s view key: the nodes learn which UA this device watches. Asks nothing.
     */public java.lang.String pqzAnonViewKeyImportNotice(PqzAnonViewScope scope) throws SdkException;
    public java.util.concurrent.CompletableFuture<PqzAnonViewExport> pqzAnonViewKeyTerms(PqzAnonViewScope scope, PqzAnonViewKey from) ;
    public java.util.concurrent.CompletableFuture<PqzAnonNotes> pqzAnonViewNotes(PqzAnonViewKey view, java.lang.String token) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> pqzAnonViewRequest(PqzAnonViewKey view, java.lang.String token, long version, java.lang.Integer k, boolean hiddenPayout) ;
    public java.util.concurrent.CompletableFuture<PqzAnonNotes> pqzAnonViewScan(PqzAnonViewKey view, java.lang.String token, PqzAnonAspLists asp) ;
    public java.util.concurrent.CompletableFuture<Prepared> pqzAnonWithdraw(PqzAnonWithdraw req) ;
    public java.util.concurrent.CompletableFuture<Prepared> pqzAnonWithdrawNext(java.lang.String op, PqzAnonCarrier by) ;
    public java.util.concurrent.CompletableFuture<PqzAnonOwed> pqzAnonWithdrawOwed(PqzAnonScanRequest req, java.lang.String nullifier, PqzAnonOwedBy by, long validBlocks) ;
    public java.util.concurrent.CompletableFuture<java.util.List<PqzAnonRelayer>> pqzAnonWithdrawRelayers(PqzAnonScanRequest req, boolean hidden) ;
    public java.util.concurrent.CompletableFuture<PqzAnonWithdrawState> pqzAnonWithdrawState(java.lang.String op) ;
    public java.util.concurrent.CompletableFuture<PqzAuditRead> pqzAuditRead(PqzAuditReadRequest r) ;
    public java.util.concurrent.CompletableFuture<PqzBalance> pqzBalance(PqzBalanceRequest r) ;
    public java.util.concurrent.CompletableFuture<PqzBalanceAll> pqzBalanceAll(PqzBalanceRequest r) ;
    public java.util.concurrent.CompletableFuture<InvoiceOffer> pqzInvoiceOffer(java.lang.String chain, java.lang.String buyer, IssuedInvoice invoice) ;
    public java.util.concurrent.CompletableFuture<PqzSecondReview> pqzPoolWithdrawSecondAuditorReview(PqzAnonWithdraw req) ;
    public java.util.concurrent.CompletableFuture<PqzReceivedPage> pqzReceived(PqzReceivedRequest r) ;
    public java.util.concurrent.CompletableFuture<PqzSecondAuditorDisclosure> pqzSecondAuditorDisclose(PqzSecondAuditorDisclosureRequest r) ;
    public java.util.concurrent.CompletableFuture<PqzSecondAuditorList> pqzSecondAuditorList(PqzSecondAuditorListRequest r) ;
    public java.util.concurrent.CompletableFuture<PqzSecondAuditorRead> pqzSecondAuditorRead(PqzSecondAuditorReadRequest r) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> pqzTaxConfirm(KeyRef signer, java.lang.String payment, java.lang.String payee, java.lang.String confirm) ;
    public java.util.concurrent.CompletableFuture<PqzTaxReview> pqzTaxFit(PqzTaxPayment r) ;
    public java.util.concurrent.CompletableFuture<IssuedInvoice> pqzTaxInvoice(PqzTaxInvoiceRequest r) ;
    public java.util.concurrent.CompletableFuture<CheckedInvoice> pqzTaxInvoiceCheck(java.lang.String chain, java.lang.String buyer, IssuedInvoice invoice) ;
    public java.util.concurrent.CompletableFuture<PqzTaxReceivedPage> pqzTaxReceived(PqzReceivedRequest r) ;
    public java.util.concurrent.CompletableFuture<PqzTaxReread> pqzTaxReread(KeyRef signer, java.lang.String payment, java.lang.String payee, java.lang.String feePayee) ;
    public java.util.concurrent.CompletableFuture<TaxSellerMatch> pqzTaxSellerMatch(TaxReceived received, TaxInvoice invoice, TaxOpened opened) ;
    public java.util.concurrent.CompletableFuture<PqzTaxSent> pqzTaxSent(PqzTaxSentRequest r) ;
    public java.util.concurrent.CompletableFuture<PqzSecondReview> pqzTransferSecondAuditorReview(PqzTransferMulti r, boolean compact) ;
    public java.util.concurrent.CompletableFuture<Prepared> preparePqzOwnerRollOver(PqzOwnerRollOver r) ;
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
    
    /**
     * The carrier of an issued invoice, in each form the format has for it.
     */public InvoiceCarried taxInvoiceCarrier(java.lang.String chain, IssuedInvoice invoice) throws SdkException;
    
    /**
     * The invoice a scanned text or a chat's payment request holds; it says whether a signature is there, never that it is good.
     */public CarriedInvoice taxInvoiceRead(java.lang.String chain, InvoiceCarrier carrier) throws SdkException;
    
    /**
     * The carrier of a payment request nobody signed.
     */public InvoiceCarried taxInvoiceRequest(java.lang.String chain, TaxInvoice invoice) throws SdkException;
    public java.util.concurrent.CompletableFuture<IssuedInvoice> taxInvoiceSign(java.lang.String chain, InvoiceSigner signer, TaxInvoice invoice) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonAudit> zetherAnonAuditScan(ZetherAnonAuditRequest r) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonCustodyAttested> zetherAnonCustodyAttest(ZetherAnonCustodyAttest req, ZetherAnonViewKey from) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonCustody> zetherAnonCustodyCheck(ZetherAnonCustodyCheck req, ZetherAnonViewKey from) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonVersions> zetherAnonDedicationsConfirm(AnonReceiveRequest req, java.util.List<AnonDedication> entries) ;
    public java.util.concurrent.CompletableFuture<Prepared> zetherAnonDepositHidden(ZetherAnonDepositHidden req) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonGroupDeposit> zetherAnonDepositPropose(ZetherAnonDepositPublic req, java.lang.String builder, boolean told, ZetherAnonViewKey from) ;
    public java.util.concurrent.CompletableFuture<Prepared> zetherAnonDepositPublic(ZetherAnonDepositPublic req) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonNote> zetherAnonImportOpening(ZetherAnonScanRequest req, java.lang.String opening) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> zetherAnonLoadReference(java.lang.String chain) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonNotes> zetherAnonNotes(ZetherAnonScanRequest req) ;
    public java.util.concurrent.CompletableFuture<AnonPayeeTerms> zetherAnonPayeeTerms(java.lang.String chain, java.lang.String token, AnonPayee payee) ;
    public java.util.concurrent.CompletableFuture<AnonReceive> zetherAnonPublishKem(AnonReceiveRequest req) ;
    public java.util.concurrent.CompletableFuture<AnonReceive> zetherAnonPublishRequest(AnonReceiveRequest req) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> zetherAnonPublishedRequest(java.lang.String chain, java.lang.String payee, java.lang.String token) ;
    public java.util.concurrent.CompletableFuture<Prepared> zetherAnonRagequit(ZetherAnonRagequit req) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonRagequitHandoff> zetherAnonRagequitProve(ZetherAnonRagequitProve req) ;
    public java.util.concurrent.CompletableFuture<Prepared> zetherAnonRagequitSign(ZetherAnonRagequitSign req) ;
    public boolean zetherAnonReady();
    public java.util.concurrent.CompletableFuture<AnonReceive> zetherAnonReceiveNext(AnonReceiveRequest req, java.lang.String group) ;
    public java.util.concurrent.CompletableFuture<java.util.List<AnonOwed>> zetherAnonReceiveOwed(AnonReceiveRequest req) ;
    public java.util.concurrent.CompletableFuture<SubmitQuote> zetherAnonReceiveQuote(AnonReceive plan) ;
    public java.util.concurrent.CompletableFuture<AnonReceived> zetherAnonReceiveResume(AnonReceiveRequest req, java.lang.String group) ;
    public java.util.concurrent.CompletableFuture<AnonReceived> zetherAnonReceiveSubmit(AnonReceive plan, SubmitQuote quote, java.util.List<AnonReceiveTerm> terms) ;
    
    /**
     * The size of the reference string `chain`'s pool proofs are made with, and how much of it a load has received so far.
     */public ZetherAnonReference zetherAnonReference(java.lang.String chain) throws SdkException;
    public java.util.concurrent.CompletableFuture<java.util.List<ZetherAnonRelayer>> zetherAnonRelayers(java.lang.String chain, java.lang.String token) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonNotes> zetherAnonReplay(ZetherAnonScanRequest req) ;
    public java.util.concurrent.CompletableFuture<AnonReceive> zetherAnonRequest(AnonReceiveRequest req) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> zetherAnonResendOpening(ZetherAnonScanRequest req, long position) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonNotes> zetherAnonScan(ZetherAnonScanRequest req) ;
    public java.util.concurrent.CompletableFuture<Prepared> zetherAnonTaxPay(ZetherAnonTaxPay r, java.lang.String confirm) ;
    public java.util.concurrent.CompletableFuture<ZetherTaxReview> zetherAnonTaxReview(ZetherAnonTaxPay r, java.lang.String reported) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonVersions> zetherAnonVersions(AnonReceiveRequest req) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> zetherAnonViewDedicationsConfirm(ZetherAnonViewKey view, java.util.List<AnonDedication> entries) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonNote> zetherAnonViewImportOpening(ZetherAnonViewKey view, java.lang.String opening) ;
    public void zetherAnonViewKeyCheckConfirm(ZetherAnonViewKey view, java.lang.String check) throws SdkException;
    public java.util.concurrent.CompletableFuture<SecretBytes> zetherAnonViewKeyExport(ZetherAnonViewScope scope, ZetherAnonViewKey from, java.lang.String check) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonViewKey> zetherAnonViewKeyImport(SecretBytes bytes, ZetherAnonViewScope scope, boolean told) ;
    
    /**
     * The notice to show before an import of `scope`'s view key: the nodes learn which UA this device watches. Asks nothing.
     */public java.lang.String zetherAnonViewKeyImportNotice(ZetherAnonViewScope scope) throws SdkException;
    public java.util.concurrent.CompletableFuture<ZetherAnonViewExport> zetherAnonViewKeyTerms(ZetherAnonViewScope scope, ZetherAnonViewKey from) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonNotes> zetherAnonViewNotes(ZetherAnonViewKey view) ;
    public java.util.concurrent.CompletableFuture<java.lang.String> zetherAnonViewRequest(ZetherAnonViewKey view, long version, java.lang.Integer k, boolean notOwnSeed) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonNotes> zetherAnonViewScan(ZetherAnonViewKey view) ;
    public java.util.concurrent.CompletableFuture<Prepared> zetherAnonWithdraw(ZetherAnonWithdraw req) ;
    public java.util.concurrent.CompletableFuture<Prepared> zetherAnonWithdrawHidden(ZetherAnonWithdrawHidden req) ;
    public java.util.concurrent.CompletableFuture<ZetherSecondReview> zetherAnonWithdrawHiddenSecondAuditorReview(ZetherAnonWithdrawHidden req) ;
    public java.util.concurrent.CompletableFuture<Prepared> zetherAnonWithdrawNext(java.lang.String op, java.lang.String ownAccount, ConfirmPayerLink ownLink) ;
    public java.util.concurrent.CompletableFuture<java.util.List<ZetherAnonRelayer>> zetherAnonWithdrawRelayers(java.lang.String chain, java.lang.String token, boolean hidden) ;
    public java.util.concurrent.CompletableFuture<ZetherAnonWithdrawState> zetherAnonWithdrawState(java.lang.String op) ;
    public java.util.concurrent.CompletableFuture<ZetherAuditRead> zetherAuditRead(ZetherAuditReadRequest r) ;
    public java.util.concurrent.CompletableFuture<ZetherBalance> zetherBalance(ZetherBalanceRequest req) ;
    public java.util.concurrent.CompletableFuture<InvoiceOffer> zetherInvoiceOffer(java.lang.String chain, java.lang.String buyer, IssuedInvoice invoice) ;
    public java.util.concurrent.CompletableFuture<ZetherKeyInfo> zetherKey(java.lang.String seed, int account) ;
    public java.util.concurrent.CompletableFuture<java.util.List<ZetherPaymentAuditor>> zetherPaymentAuditors(ZetherPaymentAuditors r) ;
    public java.util.concurrent.CompletableFuture<ZetherReceivedPage> zetherReceived(ZetherTaxCreditsRequest r) ;
    public java.util.concurrent.CompletableFuture<ZetherSecondAuditorChecked> zetherSecondAuditorCheck(ZetherSecondAuditorCheckRequest r) ;
    public java.util.concurrent.CompletableFuture<ZetherSecondAuditorDisclosure> zetherSecondAuditorDisclose(ZetherSecondAuditorDisclosureRequest r) ;
    public java.util.concurrent.CompletableFuture<ZetherSecondAuditorList> zetherSecondAuditorList(ZetherSecondAuditorListRequest r) ;
    public java.util.concurrent.CompletableFuture<ZetherSecondAuditorRead> zetherSecondAuditorRead(ZetherSecondAuditorReadRequest r) ;
    public java.util.concurrent.CompletableFuture<ZetherTaxCredits> zetherTaxCredits(ZetherTaxCreditsRequest r) ;
    public java.util.concurrent.CompletableFuture<IssuedInvoice> zetherTaxInvoice(ZetherTaxInvoiceRequest r) ;
    public java.util.concurrent.CompletableFuture<CheckedInvoice> zetherTaxInvoiceCheck(java.lang.String chain, java.lang.String buyer, IssuedInvoice i) ;
    public java.util.concurrent.CompletableFuture<ZetherTaxMatch> zetherTaxMatch(ZetherTaxReceived credit, ZetherTaxMeant meant) ;
    public java.util.concurrent.CompletableFuture<ZetherTaxReview> zetherTaxReview(ZetherTaxPayment r, java.lang.String reported) ;
    public java.util.concurrent.CompletableFuture<ZetherTaxSent> zetherTaxSent(ZetherTaxSentRequest r) ;
    public java.util.concurrent.CompletableFuture<ZetherSecondReview> zetherTransferSecondAuditorReview(ZetherTransferMulti r, boolean compact) ;
    
}

