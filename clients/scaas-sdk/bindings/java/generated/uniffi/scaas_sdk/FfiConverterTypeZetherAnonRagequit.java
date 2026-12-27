package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonRagequit implements FfiConverterRustBuffer<ZetherAnonRagequit> {
  INSTANCE;

  @Override
  public ZetherAnonRagequit read(java.nio.ByteBuffer buf) {
    return new ZetherAnonRagequit(
      FfiConverterTypeZetherAnonScanRequest.INSTANCE.read(buf),
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonNoteRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonRagequit value) {
      return (
            FfiConverterTypeZetherAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.key()) +
            FfiConverterTypeZetherAnonNoteRef.INSTANCE.allocationSize(value.note()) +
            FfiConverterString.INSTANCE.allocationSize(value.value()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.ownAccount()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock())
      );
  }

  @Override
  public void write(ZetherAnonRagequit value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterTypeKeyRef.INSTANCE.write(value.key(), buf);
      FfiConverterTypeZetherAnonNoteRef.INSTANCE.write(value.note(), buf);
      FfiConverterString.INSTANCE.write(value.value(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.ownAccount(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
  }
}



