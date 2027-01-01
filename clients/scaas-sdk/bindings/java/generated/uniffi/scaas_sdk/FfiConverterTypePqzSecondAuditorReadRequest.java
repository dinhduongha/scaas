package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditorReadRequest implements FfiConverterRustBuffer<PqzSecondAuditorReadRequest> {
  INSTANCE;

  @Override
  public PqzSecondAuditorReadRequest read(java.nio.ByteBuffer buf) {
    return new PqzSecondAuditorReadRequest(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondAuditorReadRequest value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.secondAuditor()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.entryRef())
      );
  }

  @Override
  public void write(PqzSecondAuditorReadRequest value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.secondAuditor(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
  }
}



