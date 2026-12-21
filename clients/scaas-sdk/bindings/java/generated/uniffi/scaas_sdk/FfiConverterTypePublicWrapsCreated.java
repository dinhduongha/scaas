package uniffi.scaas_sdk;


public enum FfiConverterTypePublicWrapsCreated implements FfiConverterRustBuffer<PublicWrapsCreated> {
  INSTANCE;

  @Override
  public PublicWrapsCreated read(java.nio.ByteBuffer buf) {
    return new PublicWrapsCreated(
      FfiConverterTypeWrapKind.INSTANCE.read(buf),
      FfiConverterTypePublicWrapResult.INSTANCE.read(buf),
      FfiConverterTypePublicWrapResult.INSTANCE.read(buf),
      FfiConverterTypePublicWrapResult.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PublicWrapsCreated value) {
      return (
            FfiConverterTypeWrapKind.INSTANCE.allocationSize(value.wrapKind()) +
            FfiConverterTypePublicWrapResult.INSTANCE.allocationSize(value.d0()) +
            FfiConverterTypePublicWrapResult.INSTANCE.allocationSize(value.d2()) +
            FfiConverterTypePublicWrapResult.INSTANCE.allocationSize(value.d6()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.sends()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.ops())
      );
  }

  @Override
  public void write(PublicWrapsCreated value, java.nio.ByteBuffer buf) {
      FfiConverterTypeWrapKind.INSTANCE.write(value.wrapKind(), buf);
      FfiConverterTypePublicWrapResult.INSTANCE.write(value.d0(), buf);
      FfiConverterTypePublicWrapResult.INSTANCE.write(value.d2(), buf);
      FfiConverterTypePublicWrapResult.INSTANCE.write(value.d6(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.sends(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.ops(), buf);
  }
}



