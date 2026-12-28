package uniffi.scaas_sdk;


public enum FfiConverterTypePublicWrapFacts implements FfiConverterRustBuffer<PublicWrapFacts> {
  INSTANCE;

  @Override
  public PublicWrapFacts read(java.nio.ByteBuffer buf) {
    return new PublicWrapFacts(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeWrapKind.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterSequenceTypePublicWrapWarning.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PublicWrapFacts value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.wrap()) +
            FfiConverterTypeWrapKind.INSTANCE.allocationSize(value.wrapKind()) +
            FfiConverterByte.INSTANCE.allocationSize(value.d()) +
            FfiConverterString.INSTANCE.allocationSize(value.underlying()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.label()) +
            FfiConverterString.INSTANCE.allocationSize(value.creatorId()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.adminZero()) +
            FfiConverterString.INSTANCE.allocationSize(value.features()) +
            FfiConverterString.INSTANCE.allocationSize(value.rateNum()) +
            FfiConverterString.INSTANCE.allocationSize(value.rateDen()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.wrapEnabled()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.disableReason()) +
            FfiConverterString.INSTANCE.allocationSize(value.rescueTo()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.poolOn()) +
            FfiConverterLong.INSTANCE.allocationSize(value.version()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.deprecated()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.classical()) +
            FfiConverterSequenceTypePublicWrapWarning.INSTANCE.allocationSize(value.warnings())
      );
  }

  @Override
  public void write(PublicWrapFacts value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.wrap(), buf);
      FfiConverterTypeWrapKind.INSTANCE.write(value.wrapKind(), buf);
      FfiConverterByte.INSTANCE.write(value.d(), buf);
      FfiConverterString.INSTANCE.write(value.underlying(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.label(), buf);
      FfiConverterString.INSTANCE.write(value.creatorId(), buf);
      FfiConverterBoolean.INSTANCE.write(value.adminZero(), buf);
      FfiConverterString.INSTANCE.write(value.features(), buf);
      FfiConverterString.INSTANCE.write(value.rateNum(), buf);
      FfiConverterString.INSTANCE.write(value.rateDen(), buf);
      FfiConverterBoolean.INSTANCE.write(value.wrapEnabled(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.disableReason(), buf);
      FfiConverterString.INSTANCE.write(value.rescueTo(), buf);
      FfiConverterBoolean.INSTANCE.write(value.poolOn(), buf);
      FfiConverterLong.INSTANCE.write(value.version(), buf);
      FfiConverterBoolean.INSTANCE.write(value.deprecated(), buf);
      FfiConverterBoolean.INSTANCE.write(value.classical(), buf);
      FfiConverterSequenceTypePublicWrapWarning.INSTANCE.write(value.warnings(), buf);
  }
}



