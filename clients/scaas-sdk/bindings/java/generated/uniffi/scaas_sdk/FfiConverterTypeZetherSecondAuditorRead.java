package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorRead implements FfiConverterRustBuffer<ZetherSecondAuditorRead> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorRead read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditorRead(
      FfiConverterTypeZetherSecondAuditorPlace.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherSecondAuditorPayer.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAuditLeg.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditorRead value) {
      return (
            FfiConverterTypeZetherSecondAuditorPlace.INSTANCE.allocationSize(value.place()) +
            FfiConverterOptionalTypeZetherSecondAuditorPayer.INSTANCE.allocationSize(value.payer()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterSequenceTypeZetherAuditLeg.INSTANCE.allocationSize(value.legs())
      );
  }

  @Override
  public void write(ZetherSecondAuditorRead value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherSecondAuditorPlace.INSTANCE.write(value.place(), buf);
      FfiConverterOptionalTypeZetherSecondAuditorPayer.INSTANCE.write(value.payer(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterSequenceTypeZetherAuditLeg.INSTANCE.write(value.legs(), buf);
  }
}



