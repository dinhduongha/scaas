package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAuditLeg implements FfiConverterRustBuffer<PqzAuditLeg> {
  INSTANCE;

  @Override
  public PqzAuditLeg read(java.nio.ByteBuffer buf) {
    return new PqzAuditLeg(
      FfiConverterTypePqzAuditPaid.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAuditLeg value) {
      return (
            FfiConverterTypePqzAuditPaid.INSTANCE.allocationSize(value.to()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterOptionalBoolean.INSTANCE.allocationSize(value.recipientReads())
      );
  }

  @Override
  public void write(PqzAuditLeg value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzAuditPaid.INSTANCE.write(value.to(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.amount(), buf);
      FfiConverterOptionalBoolean.INSTANCE.write(value.recipientReads(), buf);
  }
}



