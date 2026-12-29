package uniffi.scaas_sdk;


public enum FfiConverterTypeHiddenMatch implements FfiConverterRustBuffer<HiddenMatch> {
  INSTANCE;

  @Override
  public HiddenMatch read(java.nio.ByteBuffer buf) {
    return new HiddenMatch(
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(HiddenMatch value) {
      return (
            FfiConverterInteger.INSTANCE.allocationSize(value.index()) +
            FfiConverterLong.INSTANCE.allocationSize(value.createdMs())
      );
  }

  @Override
  public void write(HiddenMatch value, java.nio.ByteBuffer buf) {
      FfiConverterInteger.INSTANCE.write(value.index(), buf);
      FfiConverterLong.INSTANCE.write(value.createdMs(), buf);
  }
}



