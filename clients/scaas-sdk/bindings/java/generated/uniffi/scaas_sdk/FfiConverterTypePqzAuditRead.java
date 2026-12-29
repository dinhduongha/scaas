package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAuditRead implements FfiConverterRustBuffer<PqzAuditRead> {
  INSTANCE;

  @Override
  public PqzAuditRead read(java.nio.ByteBuffer buf) {
    return new PqzAuditRead(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypePqzAuditEntry.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzAuditLeg.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAuditTax.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAuditRead value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.entryRef()) +
            FfiConverterString.INSTANCE.allocationSize(value.fromUa()) +
            FfiConverterLong.INSTANCE.allocationSize(value.sendCounter()) +
            FfiConverterTypePqzAuditEntry.INSTANCE.allocationSize(value.entry()) +
            FfiConverterString.INSTANCE.allocationSize(value.auditor()) +
            FfiConverterLong.INSTANCE.allocationSize(value.auditorEpoch()) +
            FfiConverterLong.INSTANCE.allocationSize(value.keyVersion()) +
            FfiConverterSequenceTypePqzAuditLeg.INSTANCE.allocationSize(value.legs()) +
            FfiConverterOptionalTypePqzAuditTax.INSTANCE.allocationSize(value.tax()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.keyExposure()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterString.INSTANCE.allocationSize(value.blockHash())
      );
  }

  @Override
  public void write(PqzAuditRead value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
      FfiConverterString.INSTANCE.write(value.fromUa(), buf);
      FfiConverterLong.INSTANCE.write(value.sendCounter(), buf);
      FfiConverterTypePqzAuditEntry.INSTANCE.write(value.entry(), buf);
      FfiConverterString.INSTANCE.write(value.auditor(), buf);
      FfiConverterLong.INSTANCE.write(value.auditorEpoch(), buf);
      FfiConverterLong.INSTANCE.write(value.keyVersion(), buf);
      FfiConverterSequenceTypePqzAuditLeg.INSTANCE.write(value.legs(), buf);
      FfiConverterOptionalTypePqzAuditTax.INSTANCE.write(value.tax(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.keyExposure(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterString.INSTANCE.write(value.blockHash(), buf);
  }
}



