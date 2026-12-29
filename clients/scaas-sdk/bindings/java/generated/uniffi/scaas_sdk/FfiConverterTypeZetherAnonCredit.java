package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonCredit implements FfiConverterRustBuffer<ZetherAnonCredit> {
  INSTANCE;

  @Override
  public ZetherAnonCredit read(java.nio.ByteBuffer buf) {
    return new ZetherAnonCredit(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAmount.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonCredit value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.nf()) +
            FfiConverterTypeZetherAnonAmount.INSTANCE.allocationSize(value.amount())
      );
  }

  @Override
  public void write(ZetherAnonCredit value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.nf(), buf);
      FfiConverterTypeZetherAnonAmount.INSTANCE.write(value.amount(), buf);
  }
}



