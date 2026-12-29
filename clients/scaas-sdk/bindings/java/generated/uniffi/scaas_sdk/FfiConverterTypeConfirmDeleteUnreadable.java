package uniffi.scaas_sdk;


public enum FfiConverterTypeConfirmDeleteUnreadable implements FfiConverter<ConfirmDeleteUnreadable, java.lang.Byte> {
  INSTANCE;
  @Override
  public ConfirmDeleteUnreadable lift(java.lang.Byte value) {
      var builtinValue = FfiConverterBoolean.INSTANCE.lift(value);
      return new ConfirmDeleteUnreadable(builtinValue);
  }
  @Override
  public java.lang.Byte lower(ConfirmDeleteUnreadable value) {
      var builtinValue = value.value();
      return FfiConverterBoolean.INSTANCE.lower(builtinValue);
  }
  @Override
  public ConfirmDeleteUnreadable read(java.nio.ByteBuffer buf) {
      var builtinValue = FfiConverterBoolean.INSTANCE.read(buf);
      return new ConfirmDeleteUnreadable(builtinValue);
  }
  @Override
  public long allocationSize(ConfirmDeleteUnreadable value) {
      var builtinValue = value.value();
      return FfiConverterBoolean.INSTANCE.allocationSize(builtinValue);
  }
  @Override
  public void write(ConfirmDeleteUnreadable value, java.nio.ByteBuffer buf) {
      var builtinValue = value.value();
      FfiConverterBoolean.INSTANCE.write(builtinValue, buf);
  }
}




