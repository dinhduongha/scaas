package uniffi.scaas_sdk;


public enum FfiConverterTypeConfirmDeleteUnbacked implements FfiConverter<ConfirmDeleteUnbacked, java.lang.Byte> {
  INSTANCE;
  @Override
  public ConfirmDeleteUnbacked lift(java.lang.Byte value) {
      var builtinValue = FfiConverterBoolean.INSTANCE.lift(value);
      return new ConfirmDeleteUnbacked(builtinValue);
  }
  @Override
  public java.lang.Byte lower(ConfirmDeleteUnbacked value) {
      var builtinValue = value.value();
      return FfiConverterBoolean.INSTANCE.lower(builtinValue);
  }
  @Override
  public ConfirmDeleteUnbacked read(java.nio.ByteBuffer buf) {
      var builtinValue = FfiConverterBoolean.INSTANCE.read(buf);
      return new ConfirmDeleteUnbacked(builtinValue);
  }
  @Override
  public long allocationSize(ConfirmDeleteUnbacked value) {
      var builtinValue = value.value();
      return FfiConverterBoolean.INSTANCE.allocationSize(builtinValue);
  }
  @Override
  public void write(ConfirmDeleteUnbacked value, java.nio.ByteBuffer buf) {
      var builtinValue = value.value();
      FfiConverterBoolean.INSTANCE.write(builtinValue, buf);
  }
}




