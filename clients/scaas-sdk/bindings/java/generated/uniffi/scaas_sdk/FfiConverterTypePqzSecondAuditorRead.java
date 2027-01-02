package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditorRead implements FfiConverterRustBuffer<PqzSecondAuditorRead> {
  INSTANCE;

  @Override
  public PqzSecondAuditorRead read(java.nio.ByteBuffer buf) {
    return new PqzSecondAuditorRead(
      FfiConverterTypePqzSecondAuditorPlace.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzSecondAuditorPayer.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzAuditLeg.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondAuditorRead value) {
      return (
            FfiConverterTypePqzSecondAuditorPlace.INSTANCE.allocationSize(value.place()) +
            FfiConverterOptionalTypePqzSecondAuditorPayer.INSTANCE.allocationSize(value.payer()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterSequenceTypePqzAuditLeg.INSTANCE.allocationSize(value.legs())
      );
  }

  @Override
  public void write(PqzSecondAuditorRead value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzSecondAuditorPlace.INSTANCE.write(value.place(), buf);
      FfiConverterOptionalTypePqzSecondAuditorPayer.INSTANCE.write(value.payer(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterSequenceTypePqzAuditLeg.INSTANCE.write(value.legs(), buf);
  }
}



