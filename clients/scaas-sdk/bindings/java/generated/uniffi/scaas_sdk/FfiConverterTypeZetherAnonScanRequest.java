package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonScanRequest implements FfiConverterRustBuffer<ZetherAnonScanRequest> {
  INSTANCE;

  @Override
  public ZetherAnonScanRequest read(java.nio.ByteBuffer buf) {
    return new ZetherAnonScanRequest(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAnonAspLists.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonScanRequest value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.account()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.tableBits()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.boundBits()) +
            FfiConverterOptionalTypeZetherAnonAspLists.INSTANCE.allocationSize(value.asp())
      );
  }

  @Override
  public void write(ZetherAnonScanRequest value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.account(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.tableBits(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.boundBits(), buf);
      FfiConverterOptionalTypeZetherAnonAspLists.INSTANCE.write(value.asp(), buf);
  }
}



