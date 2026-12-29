package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonRagequitSign implements FfiConverterRustBuffer<PqzAnonRagequitSign> {
  INSTANCE;

  @Override
  public PqzAnonRagequitSign read(java.nio.ByteBuffer buf) {
    return new PqzAnonRagequitSign(
      FfiConverterTypePqzAnonScanRequest.INSTANCE.read(buf),
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterTypePqzAnonRagequitHandoff.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonRagequitSign value) {
      return (
            FfiConverterTypePqzAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.key()) +
            FfiConverterTypePqzAnonRagequitHandoff.INSTANCE.allocationSize(value.handoff()) +
            FfiConverterString.INSTANCE.allocationSize(value.value()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.ownAccount()) +
            FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.allocationSize(value.ownLink())
      );
  }

  @Override
  public void write(PqzAnonRagequitSign value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterTypeKeyRef.INSTANCE.write(value.key(), buf);
      FfiConverterTypePqzAnonRagequitHandoff.INSTANCE.write(value.handoff(), buf);
      FfiConverterString.INSTANCE.write(value.value(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.ownAccount(), buf);
      FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.write(value.ownLink(), buf);
  }
}



