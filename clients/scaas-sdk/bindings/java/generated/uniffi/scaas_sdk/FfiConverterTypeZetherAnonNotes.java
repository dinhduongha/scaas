package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonNotes implements FfiConverterRustBuffer<ZetherAnonNotes> {
  INSTANCE;

  @Override
  public ZetherAnonNotes read(java.nio.ByteBuffer buf) {
    return new ZetherAnonNotes(
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAnonNote.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAnonCredit.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAnonTaxCredit.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAnonTaxPayment.INSTANCE.read(buf),
      FfiConverterInt32Array.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonNotes value) {
      return (
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.pausedUntil()) +
            FfiConverterSequenceTypeZetherAnonNote.INSTANCE.allocationSize(value.notes()) +
            FfiConverterSequenceTypeZetherAnonCredit.INSTANCE.allocationSize(value.credits()) +
            FfiConverterSequenceTypeZetherAnonTaxCredit.INSTANCE.allocationSize(value.taxed()) +
            FfiConverterSequenceTypeZetherAnonTaxPayment.INSTANCE.allocationSize(value.paid()) +
            FfiConverterInt32Array.INSTANCE.allocationSize(value.aspRefused())
      );
  }

  @Override
  public void write(ZetherAnonNotes value, java.nio.ByteBuffer buf) {
      FfiConverterOptionalLong.INSTANCE.write(value.block(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.pausedUntil(), buf);
      FfiConverterSequenceTypeZetherAnonNote.INSTANCE.write(value.notes(), buf);
      FfiConverterSequenceTypeZetherAnonCredit.INSTANCE.write(value.credits(), buf);
      FfiConverterSequenceTypeZetherAnonTaxCredit.INSTANCE.write(value.taxed(), buf);
      FfiConverterSequenceTypeZetherAnonTaxPayment.INSTANCE.write(value.paid(), buf);
      FfiConverterInt32Array.INSTANCE.write(value.aspRefused(), buf);
  }
}



