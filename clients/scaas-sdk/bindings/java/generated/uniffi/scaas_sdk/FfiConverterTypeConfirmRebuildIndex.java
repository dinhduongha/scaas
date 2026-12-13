package uniffi.scaas_sdk;


public enum FfiConverterTypeConfirmRebuildIndex implements FfiConverter<ConfirmRebuildIndex, java.lang.Byte> {
  INSTANCE;
  @Override
  public ConfirmRebuildIndex lift(java.lang.Byte value) {
      var builtinValue = FfiConverterBoolean.INSTANCE.lift(value);
      return new ConfirmRebuildIndex(builtinValue);
  }
  @Override
  public java.lang.Byte lower(ConfirmRebuildIndex value) {
      var builtinValue = value.value();
      return FfiConverterBoolean.INSTANCE.lower(builtinValue);
  }
  @Override
  public ConfirmRebuildIndex read(java.nio.ByteBuffer buf) {
      var builtinValue = FfiConverterBoolean.INSTANCE.read(buf);
      return new ConfirmRebuildIndex(builtinValue);
  }
  @Override
  public long allocationSize(ConfirmRebuildIndex value) {
      var builtinValue = value.value();
      return FfiConverterBoolean.INSTANCE.allocationSize(builtinValue);
  }
  @Override
  public void write(ConfirmRebuildIndex value, java.nio.ByteBuffer buf) {
      var builtinValue = value.value();
      FfiConverterBoolean.INSTANCE.write(builtinValue, buf);
  }
}




