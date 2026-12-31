package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorChecked implements FfiConverterRustBuffer<ZetherSecondAuditorChecked> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorChecked read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditorChecked(
      FfiConverterTypeZetherSecondAuditorPlace.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherSecondAuditorPayer.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditorChecked value) {
      return (
            FfiConverterTypeZetherSecondAuditorPlace.INSTANCE.allocationSize(value.place()) +
            FfiConverterOptionalTypeZetherSecondAuditorPayer.INSTANCE.allocationSize(value.payer()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.payees())
      );
  }

  @Override
  public void write(ZetherSecondAuditorChecked value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherSecondAuditorPlace.INSTANCE.write(value.place(), buf);
      FfiConverterOptionalTypeZetherSecondAuditorPayer.INSTANCE.write(value.payer(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.payees(), buf);
  }
}



