package uniffi.scaas_sdk;


public enum FfiConverterTypePublicWraps implements FfiConverterRustBuffer<PublicWraps> {
  INSTANCE;

  @Override
  public PublicWraps read(java.nio.ByteBuffer buf) {
    return new PublicWraps(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePublicWrapPlaces.INSTANCE.read(buf),
      FfiConverterTypePublicWrapPlaces.INSTANCE.read(buf),
      FfiConverterOptionalByte.INSTANCE.read(buf),
      FfiConverterTypeWrapKind.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceTypePublicWrapFacts.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PublicWraps value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.underlying()) +
            FfiConverterTypePublicWrapPlaces.INSTANCE.allocationSize(value.zether()) +
            FfiConverterTypePublicWrapPlaces.INSTANCE.allocationSize(value.pqz()) +
            FfiConverterOptionalByte.INSTANCE.allocationSize(value.decimals()) +
            FfiConverterTypeWrapKind.INSTANCE.allocationSize(value.defaultKind()) +
            FfiConverterByte.INSTANCE.allocationSize(value.defaultD()) +
            FfiConverterString.INSTANCE.allocationSize(value.defaultReason()) +
            FfiConverterSequenceTypePublicWrapFacts.INSTANCE.allocationSize(value.facts())
      );
  }

  @Override
  public void write(PublicWraps value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.underlying(), buf);
      FfiConverterTypePublicWrapPlaces.INSTANCE.write(value.zether(), buf);
      FfiConverterTypePublicWrapPlaces.INSTANCE.write(value.pqz(), buf);
      FfiConverterOptionalByte.INSTANCE.write(value.decimals(), buf);
      FfiConverterTypeWrapKind.INSTANCE.write(value.defaultKind(), buf);
      FfiConverterByte.INSTANCE.write(value.defaultD(), buf);
      FfiConverterString.INSTANCE.write(value.defaultReason(), buf);
      FfiConverterSequenceTypePublicWrapFacts.INSTANCE.write(value.facts(), buf);
  }
}



