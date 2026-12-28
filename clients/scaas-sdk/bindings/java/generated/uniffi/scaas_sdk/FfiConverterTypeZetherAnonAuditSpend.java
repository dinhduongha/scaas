package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAuditSpend implements FfiConverterRustBuffer<ZetherAnonAuditSpend> {
  INSTANCE;

  @Override
  public ZetherAnonAuditSpend read(java.nio.ByteBuffer buf) {
    return new ZetherAnonAuditSpend(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAuditAmount.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAuditLink.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonAuditSpend value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.position()) +
            FfiConverterString.INSTANCE.allocationSize(value.nf()) +
            FfiConverterByte.INSTANCE.allocationSize(value.kind()) +
            FfiConverterString.INSTANCE.allocationSize(value.fee()) +
            FfiConverterTypeZetherAnonAuditAmount.INSTANCE.allocationSize(value.payout()) +
            FfiConverterTypeZetherAnonAuditLink.INSTANCE.allocationSize(value.link())
      );
  }

  @Override
  public void write(ZetherAnonAuditSpend value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.position(), buf);
      FfiConverterString.INSTANCE.write(value.nf(), buf);
      FfiConverterByte.INSTANCE.write(value.kind(), buf);
      FfiConverterString.INSTANCE.write(value.fee(), buf);
      FfiConverterTypeZetherAnonAuditAmount.INSTANCE.write(value.payout(), buf);
      FfiConverterTypeZetherAnonAuditLink.INSTANCE.write(value.link(), buf);
  }
}



