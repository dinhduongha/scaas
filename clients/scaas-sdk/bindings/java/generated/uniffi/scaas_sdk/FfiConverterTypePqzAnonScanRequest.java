package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonScanRequest implements FfiConverterRustBuffer<PqzAnonScanRequest> {
  INSTANCE;

  @Override
  public PqzAnonScanRequest read(java.nio.ByteBuffer buf) {
    return new PqzAnonScanRequest(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypeKeyRef.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonAspLists.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonScanRequest value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterOptionalTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterOptionalTypePqzAnonAspLists.INSTANCE.allocationSize(value.asp())
      );
  }

  @Override
  public void write(PqzAnonScanRequest value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterOptionalTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterOptionalTypePqzAnonAspLists.INSTANCE.write(value.asp(), buf);
  }
}



