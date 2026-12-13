package uniffi.scaas_sdk;


public enum FfiConverterTypeConfirmPurgeTombstones implements FfiConverter<ConfirmPurgeTombstones, java.lang.Byte> {
  INSTANCE;
  @Override
  public ConfirmPurgeTombstones lift(java.lang.Byte value) {
      var builtinValue = FfiConverterBoolean.INSTANCE.lift(value);
      return new ConfirmPurgeTombstones(builtinValue);
  }
  @Override
  public java.lang.Byte lower(ConfirmPurgeTombstones value) {
      var builtinValue = value.value();
      return FfiConverterBoolean.INSTANCE.lower(builtinValue);
  }
  @Override
  public ConfirmPurgeTombstones read(java.nio.ByteBuffer buf) {
      var builtinValue = FfiConverterBoolean.INSTANCE.read(buf);
      return new ConfirmPurgeTombstones(builtinValue);
  }
  @Override
  public long allocationSize(ConfirmPurgeTombstones value) {
      var builtinValue = value.value();
      return FfiConverterBoolean.INSTANCE.allocationSize(builtinValue);
  }
  @Override
  public void write(ConfirmPurgeTombstones value, java.nio.ByteBuffer buf) {
      var builtinValue = value.value();
      FfiConverterBoolean.INSTANCE.write(builtinValue, buf);
  }
}




