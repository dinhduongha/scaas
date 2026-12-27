package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonRequestAuth implements FfiConverterRustBuffer<PqzAnonRequestAuth> {
  INSTANCE;

  @Override
  public PqzAnonRequestAuth read(java.nio.ByteBuffer buf) {
    return new PqzAnonRequestAuth(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonRequestAuth value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.verifier()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.pqzVerifierEpoch()) +
            FfiConverterLong.INSTANCE.allocationSize(value.verdictValidUntil()) +
            FfiConverterLong.INSTANCE.allocationSize(value.expiresAt()) +
            FfiConverterString.INSTANCE.allocationSize(value.requestSig()) +
            FfiConverterString.INSTANCE.allocationSize(value.origin())
      );
  }

  @Override
  public void write(PqzAnonRequestAuth value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.verifier(), buf);
      FfiConverterInteger.INSTANCE.write(value.pqzVerifierEpoch(), buf);
      FfiConverterLong.INSTANCE.write(value.verdictValidUntil(), buf);
      FfiConverterLong.INSTANCE.write(value.expiresAt(), buf);
      FfiConverterString.INSTANCE.write(value.requestSig(), buf);
      FfiConverterString.INSTANCE.write(value.origin(), buf);
  }
}



