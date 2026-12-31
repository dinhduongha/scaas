package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorDisclosure implements FfiConverterRustBuffer<ZetherSecondAuditorDisclosure> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorDisclosure read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditorDisclosure(
      FfiConverterTypeZetherSecondAuditorPlace.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditorDisclosure value) {
      return (
            FfiConverterTypeZetherSecondAuditorPlace.INSTANCE.allocationSize(value.place()) +
            FfiConverterLong.INSTANCE.allocationSize(value.index()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterByte.INSTANCE.allocationSize(value.kind()) +
            FfiConverterString.INSTANCE.allocationSize(value.opening())
      );
  }

  @Override
  public void write(ZetherSecondAuditorDisclosure value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherSecondAuditorPlace.INSTANCE.write(value.place(), buf);
      FfiConverterLong.INSTANCE.write(value.index(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
      FfiConverterByte.INSTANCE.write(value.kind(), buf);
      FfiConverterString.INSTANCE.write(value.opening(), buf);
  }
}



