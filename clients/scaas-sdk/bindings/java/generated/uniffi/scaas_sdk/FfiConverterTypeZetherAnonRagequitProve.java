package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonRagequitProve implements FfiConverterRustBuffer<ZetherAnonRagequitProve> {
  INSTANCE;

  @Override
  public ZetherAnonRagequitProve read(java.nio.ByteBuffer buf) {
    return new ZetherAnonRagequitProve(
      FfiConverterTypeZetherAnonScanRequest.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonNoteRef.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonRagequitTerms.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonRagequitProve value) {
      return (
            FfiConverterTypeZetherAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterTypeZetherAnonNoteRef.INSTANCE.allocationSize(value.note()) +
            FfiConverterTypeZetherAnonRagequitTerms.INSTANCE.allocationSize(value.confirmed()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock())
      );
  }

  @Override
  public void write(ZetherAnonRagequitProve value, java.nio.ByteBuffer buf) {
      FfiConverterTypeZetherAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterTypeZetherAnonNoteRef.INSTANCE.write(value.note(), buf);
      FfiConverterTypeZetherAnonRagequitTerms.INSTANCE.write(value.confirmed(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
  }
}



