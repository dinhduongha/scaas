package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonHandoff implements FfiConverterRustBuffer<PqzAnonHandoff> {
  INSTANCE;

  @Override
  public PqzAnonHandoff read(java.nio.ByteBuffer buf) {
    return new PqzAnonHandoff(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzAnonAskedSigner.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonHandoff value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.depositNo()) +
            FfiConverterString.INSTANCE.allocationSize(value.leaf()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterString.INSTANCE.allocationSize(value.statement()) +
            FfiConverterString.INSTANCE.allocationSize(value.proof()) +
            FfiConverterString.INSTANCE.allocationSize(value.statementHash()) +
            FfiConverterString.INSTANCE.allocationSize(value.proofHash()) +
            FfiConverterString.INSTANCE.allocationSize(value.verifier()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.pqzVerifierEpoch()) +
            FfiConverterSequenceTypePqzAnonAskedSigner.INSTANCE.allocationSize(value.signers()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.verdictValidUntil()) +
            FfiConverterString.INSTANCE.allocationSize(value.origin())
      );
  }

  @Override
  public void write(PqzAnonHandoff value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.depositNo(), buf);
      FfiConverterString.INSTANCE.write(value.leaf(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterString.INSTANCE.write(value.statement(), buf);
      FfiConverterString.INSTANCE.write(value.proof(), buf);
      FfiConverterString.INSTANCE.write(value.statementHash(), buf);
      FfiConverterString.INSTANCE.write(value.proofHash(), buf);
      FfiConverterString.INSTANCE.write(value.verifier(), buf);
      FfiConverterInteger.INSTANCE.write(value.pqzVerifierEpoch(), buf);
      FfiConverterSequenceTypePqzAnonAskedSigner.INSTANCE.write(value.signers(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.verdictValidUntil(), buf);
      FfiConverterString.INSTANCE.write(value.origin(), buf);
  }
}



