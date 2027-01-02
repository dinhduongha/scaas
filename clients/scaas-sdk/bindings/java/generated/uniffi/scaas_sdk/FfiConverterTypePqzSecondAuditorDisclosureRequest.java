package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditorDisclosureRequest implements FfiConverterRustBuffer<PqzSecondAuditorDisclosureRequest> {
  INSTANCE;

  @Override
  public PqzSecondAuditorDisclosureRequest read(java.nio.ByteBuffer buf) {
    return new PqzSecondAuditorDisclosureRequest(
      FfiConverterTypePqzSecondAuditorReadRequest.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondAuditorDisclosureRequest value) {
      return (
            FfiConverterTypePqzSecondAuditorReadRequest.INSTANCE.allocationSize(value.entry()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.index())
      );
  }

  @Override
  public void write(PqzSecondAuditorDisclosureRequest value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzSecondAuditorReadRequest.INSTANCE.write(value.entry(), buf);
      FfiConverterInteger.INSTANCE.write(value.index(), buf);
  }
}



