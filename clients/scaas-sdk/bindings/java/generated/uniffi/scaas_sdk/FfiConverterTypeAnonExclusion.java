package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonExclusion implements FfiConverter<AnonExclusion, java.lang.foreign.MemorySegment> {
  INSTANCE;
  @Override
  public AnonExclusion lift(java.lang.foreign.MemorySegment value) {
      var builtinValue = FfiConverterTypeAnonExclusionValue.INSTANCE.lift(value);
      return new AnonExclusion(builtinValue);
  }
  @Override
  public java.lang.foreign.MemorySegment lower(AnonExclusion value) {
      var builtinValue = value.value();
      return FfiConverterTypeAnonExclusionValue.INSTANCE.lower(builtinValue);
  }
  @Override
  public AnonExclusion read(java.nio.ByteBuffer buf) {
      var builtinValue = FfiConverterTypeAnonExclusionValue.INSTANCE.read(buf);
      return new AnonExclusion(builtinValue);
  }
  @Override
  public long allocationSize(AnonExclusion value) {
      var builtinValue = value.value();
      return FfiConverterTypeAnonExclusionValue.INSTANCE.allocationSize(builtinValue);
  }
  @Override
  public void write(AnonExclusion value, java.nio.ByteBuffer buf) {
      var builtinValue = value.value();
      FfiConverterTypeAnonExclusionValue.INSTANCE.write(builtinValue, buf);
  }
}




