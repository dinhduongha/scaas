package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherReceived implements FfiConverterRustBuffer<ZetherReceived> {
  INSTANCE;

  @Override
  public ZetherReceived read(java.nio.ByteBuffer buf) {
    return new ZetherReceived(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypeZetherReceivedFrom.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherReceived value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.pendingSeq()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterTypeZetherReceivedFrom.INSTANCE.allocationSize(value.from()) +
            FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(ZetherReceived value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.pendingSeq(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.amount(), buf);
      FfiConverterTypeZetherReceivedFrom.INSTANCE.write(value.from(), buf);
      FfiConverterOptionalTypeZetherSecondAuditorOf.INSTANCE.write(value.secondAuditor(), buf);
  }
}



