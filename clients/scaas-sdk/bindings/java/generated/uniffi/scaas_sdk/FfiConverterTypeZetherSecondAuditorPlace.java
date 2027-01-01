package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorPlace implements FfiConverterRustBuffer<ZetherSecondAuditorPlace> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorPlace read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditorPlace(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditorPlace value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.chainUid()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.ofTheRead()) +
            FfiConverterString.INSTANCE.allocationSize(value.entryRef()) +
            FfiConverterLong.INSTANCE.allocationSize(value.landedBlock()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterString.INSTANCE.allocationSize(value.blockHash()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.sources())
      );
  }

  @Override
  public void write(ZetherSecondAuditorPlace value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.chainUid(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterBoolean.INSTANCE.write(value.ofTheRead(), buf);
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
      FfiConverterLong.INSTANCE.write(value.landedBlock(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterString.INSTANCE.write(value.blockHash(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.sources(), buf);
  }
}



