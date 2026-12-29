package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonRagequitProve implements FfiConverterRustBuffer<PqzAnonRagequitProve> {
  INSTANCE;

  @Override
  public PqzAnonRagequitProve read(java.nio.ByteBuffer buf) {
    return new PqzAnonRagequitProve(
      FfiConverterTypePqzAnonScanRequest.INSTANCE.read(buf),
      FfiConverterTypePqzAnonNoteId.INSTANCE.read(buf),
      FfiConverterTypePqzAnonRagequitTerms.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonRagequitProve value) {
      return (
            FfiConverterTypePqzAnonScanRequest.INSTANCE.allocationSize(value.scan()) +
            FfiConverterTypePqzAnonNoteId.INSTANCE.allocationSize(value.note()) +
            FfiConverterTypePqzAnonRagequitTerms.INSTANCE.allocationSize(value.confirmed()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validBlocks())
      );
  }

  @Override
  public void write(PqzAnonRagequitProve value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzAnonScanRequest.INSTANCE.write(value.scan(), buf);
      FfiConverterTypePqzAnonNoteId.INSTANCE.write(value.note(), buf);
      FfiConverterTypePqzAnonRagequitTerms.INSTANCE.write(value.confirmed(), buf);
      FfiConverterLong.INSTANCE.write(value.validBlocks(), buf);
  }
}



