package uniffi.scaas_sdk;


public enum FfiConverterTypeDeletePreview implements FfiConverterRustBuffer<DeletePreview> {
  INSTANCE;

  @Override
  public DeletePreview read(java.nio.ByteBuffer buf) {
    return new DeletePreview(
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(DeletePreview value) {
      return (
            FfiConverterInteger.INSTANCE.allocationSize(value.seeds()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.unbacked())
      );
  }

  @Override
  public void write(DeletePreview value, java.nio.ByteBuffer buf) {
      FfiConverterInteger.INSTANCE.write(value.seeds(), buf);
      FfiConverterInteger.INSTANCE.write(value.unbacked(), buf);
  }
}



