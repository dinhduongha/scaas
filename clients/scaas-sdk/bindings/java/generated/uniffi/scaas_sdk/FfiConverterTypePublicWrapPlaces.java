package uniffi.scaas_sdk;


public enum FfiConverterTypePublicWrapPlaces implements FfiConverterRustBuffer<PublicWrapPlaces> {
  INSTANCE;

  @Override
  public PublicWrapPlaces read(java.nio.ByteBuffer buf) {
    return new PublicWrapPlaces(
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PublicWrapPlaces value) {
      return (
            FfiConverterOptionalString.INSTANCE.allocationSize(value.d0()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.d2()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.d6())
      );
  }

  @Override
  public void write(PublicWrapPlaces value, java.nio.ByteBuffer buf) {
      FfiConverterOptionalString.INSTANCE.write(value.d0(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.d2(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.d6(), buf);
  }
}



