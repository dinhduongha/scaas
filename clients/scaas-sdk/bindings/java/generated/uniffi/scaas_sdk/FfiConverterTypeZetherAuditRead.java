package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAuditRead implements FfiConverterRustBuffer<ZetherAuditRead> {
  INSTANCE;

  @Override
  public ZetherAuditRead read(java.nio.ByteBuffer buf) {
    return new ZetherAuditRead(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypeZetherAuditEntry.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherAuditLine.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAuditLeg.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAuditTax.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAuditRead value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.entryRef()) +
            FfiConverterString.INSTANCE.allocationSize(value.fromUa()) +
            FfiConverterLong.INSTANCE.allocationSize(value.sendCounter()) +
            FfiConverterTypeZetherAuditEntry.INSTANCE.allocationSize(value.entry()) +
            FfiConverterString.INSTANCE.allocationSize(value.auditor()) +
            FfiConverterTypeZetherAuditLine.INSTANCE.allocationSize(value.line()) +
            FfiConverterSequenceTypeZetherAuditLeg.INSTANCE.allocationSize(value.legs()) +
            FfiConverterOptionalTypeZetherAuditTax.INSTANCE.allocationSize(value.tax()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterString.INSTANCE.allocationSize(value.blockHash())
      );
  }

  @Override
  public void write(ZetherAuditRead value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
      FfiConverterString.INSTANCE.write(value.fromUa(), buf);
      FfiConverterLong.INSTANCE.write(value.sendCounter(), buf);
      FfiConverterTypeZetherAuditEntry.INSTANCE.write(value.entry(), buf);
      FfiConverterString.INSTANCE.write(value.auditor(), buf);
      FfiConverterTypeZetherAuditLine.INSTANCE.write(value.line(), buf);
      FfiConverterSequenceTypeZetherAuditLeg.INSTANCE.write(value.legs(), buf);
      FfiConverterOptionalTypeZetherAuditTax.INSTANCE.write(value.tax(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterString.INSTANCE.write(value.blockHash(), buf);
  }
}



