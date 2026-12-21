package uniffi.scaas_sdk;


public enum FfiConverterTypeCreatePublicWraps implements FfiConverterRustBuffer<CreatePublicWraps> {
  INSTANCE;

  @Override
  public CreatePublicWraps read(java.nio.ByteBuffer buf) {
    return new CreatePublicWraps(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeWrapKind.INSTANCE.read(buf),
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(CreatePublicWraps value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.underlying()) +
            FfiConverterTypeWrapKind.INSTANCE.allocationSize(value.wrapKind()) +
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.payer()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.underlyingFeeOnTop())
      );
  }

  @Override
  public void write(CreatePublicWraps value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.underlying(), buf);
      FfiConverterTypeWrapKind.INSTANCE.write(value.wrapKind(), buf);
      FfiConverterTypeKeyRef.INSTANCE.write(value.payer(), buf);
      FfiConverterBoolean.INSTANCE.write(value.underlyingFeeOnTop(), buf);
  }
}



