package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonRagequitSign implements FfiConverterRustBuffer<ZetherAnonRagequitSign> {
  INSTANCE;

  @Override
  public ZetherAnonRagequitSign read(java.nio.ByteBuffer buf) {
    return new ZetherAnonRagequitSign(
      FfiConverterTypeZetherAnonScanRequest.INSTANCE.read(buf),
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonRagequitHandoff.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonRagequitSign value) {
      return (
            FfiConverterTypeZetherAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.key()) +
            FfiConverterTypeZetherAnonRagequitHandoff.INSTANCE.allocationSize(value.handoff()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.ownAccount()) +
            FfiConverterString.INSTANCE.allocationSize(value.value())
      );
  }

  @Override
  public void write(ZetherAnonRagequitSign value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterTypeKeyRef.INSTANCE.write(value.key(), buf);
      FfiConverterTypeZetherAnonRagequitHandoff.INSTANCE.write(value.handoff(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.ownAccount(), buf);
      FfiConverterString.INSTANCE.write(value.value(), buf);
  }
}



