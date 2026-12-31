package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonPayoutHandoff implements FfiConverterRustBuffer<PqzAnonPayoutHandoff> {
  INSTANCE;

  @Override
  public PqzAnonPayoutHandoff read(java.nio.ByteBuffer buf) {
    return new PqzAnonPayoutHandoff(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzAnonAskedSigner.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonPayoutHandoff value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.entry()) +
            FfiConverterString.INSTANCE.allocationSize(value.args()) +
            FfiConverterString.INSTANCE.allocationSize(value.statement()) +
            FfiConverterString.INSTANCE.allocationSize(value.proof()) +
            FfiConverterString.INSTANCE.allocationSize(value.statementHash()) +
            FfiConverterString.INSTANCE.allocationSize(value.proofHash()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterString.INSTANCE.allocationSize(value.verifier()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.pqzVerifierEpoch()) +
            FfiConverterSequenceTypePqzAnonAskedSigner.INSTANCE.allocationSize(value.signers()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.verdictValidUntil()) +
            FfiConverterString.INSTANCE.allocationSize(value.origin())
      );
  }

  @Override
  public void write(PqzAnonPayoutHandoff value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.entry(), buf);
      FfiConverterString.INSTANCE.write(value.args(), buf);
      FfiConverterString.INSTANCE.write(value.statement(), buf);
      FfiConverterString.INSTANCE.write(value.proof(), buf);
      FfiConverterString.INSTANCE.write(value.statementHash(), buf);
      FfiConverterString.INSTANCE.write(value.proofHash(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterString.INSTANCE.write(value.verifier(), buf);
      FfiConverterInteger.INSTANCE.write(value.pqzVerifierEpoch(), buf);
      FfiConverterSequenceTypePqzAnonAskedSigner.INSTANCE.write(value.signers(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.verdictValidUntil(), buf);
      FfiConverterString.INSTANCE.write(value.origin(), buf);
  }
}



