package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorDisclosureRequest implements FfiConverterRustBuffer<ZetherSecondAuditorDisclosureRequest> {
  INSTANCE;

  @Override
  public ZetherSecondAuditorDisclosureRequest read(java.nio.ByteBuffer buf) {
    return new ZetherSecondAuditorDisclosureRequest(
      FfiConverterTypeZetherSecondAuditorReadRequest.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherSecondAuditorDisclosureRequest value) {
      return (
            FfiConverterTypeZetherSecondAuditorReadRequest.INSTANCE.allocationSize(value.entry()) +
            FfiConverterLong.INSTANCE.allocationSize(value.index())
      );
  }

  @Override
  public void write(ZetherSecondAuditorDisclosureRequest value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherSecondAuditorReadRequest.INSTANCE.write(value.entry(), buf);
      FfiConverterLong.INSTANCE.write(value.index(), buf);
  }
}



