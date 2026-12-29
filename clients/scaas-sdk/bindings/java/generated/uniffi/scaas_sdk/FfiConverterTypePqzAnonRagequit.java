package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonRagequit implements FfiConverterRustBuffer<PqzAnonRagequit> {
  INSTANCE;

  @Override
  public PqzAnonRagequit read(java.nio.ByteBuffer buf) {
    return new PqzAnonRagequit(
      FfiConverterTypePqzAnonScanRequest.INSTANCE.read(buf),
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterTypePqzAnonNoteId.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonRagequit value) {
      return (
            FfiConverterTypePqzAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.key()) +
            FfiConverterTypePqzAnonNoteId.INSTANCE.allocationSize(value.note()) +
            FfiConverterString.INSTANCE.allocationSize(value.value()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.hidden()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validBlocks()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.ownAccount()) +
            FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.allocationSize(value.ownLink())
      );
  }

  @Override
  public void write(PqzAnonRagequit value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterTypeKeyRef.INSTANCE.write(value.key(), buf);
      FfiConverterTypePqzAnonNoteId.INSTANCE.write(value.note(), buf);
      FfiConverterString.INSTANCE.write(value.value(), buf);
      FfiConverterBoolean.INSTANCE.write(value.hidden(), buf);
      FfiConverterLong.INSTANCE.write(value.validBlocks(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.ownAccount(), buf);
      FfiConverterOptionalTypeConfirmPayerLink.INSTANCE.write(value.ownLink(), buf);
  }
}



