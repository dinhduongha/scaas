package uniffi.scaas_sdk;


public enum FfiConverterTypePqzOwnerRollOver implements FfiConverterRustBuffer<PqzOwnerRollOver> {
  INSTANCE;

  @Override
  public PqzOwnerRollOver read(java.nio.ByteBuffer buf) {
    return new PqzOwnerRollOver(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzOwnerRollOver value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterLong.INSTANCE.allocationSize(value.keyVersion()) +
            FfiConverterLong.INSTANCE.allocationSize(value.n()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock())
      );
  }

  @Override
  public void write(PqzOwnerRollOver value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterLong.INSTANCE.write(value.keyVersion(), buf);
      FfiConverterLong.INSTANCE.write(value.n(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
  }
}



