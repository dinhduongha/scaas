package uniffi.scaas_sdk;


public enum FfiConverterTypeChainSettingsMap implements FfiConverter<ChainSettingsMap, java.lang.foreign.MemorySegment> {
  INSTANCE;
  @Override
  public ChainSettingsMap lift(java.lang.foreign.MemorySegment value) {
      var builtinValue = FfiConverterMapStringTypeChainSettings.INSTANCE.lift(value);
      return new ChainSettingsMap(builtinValue);
  }
  @Override
  public java.lang.foreign.MemorySegment lower(ChainSettingsMap value) {
      var builtinValue = value.value();
      return FfiConverterMapStringTypeChainSettings.INSTANCE.lower(builtinValue);
  }
  @Override
  public ChainSettingsMap read(java.nio.ByteBuffer buf) {
      var builtinValue = FfiConverterMapStringTypeChainSettings.INSTANCE.read(buf);
      return new ChainSettingsMap(builtinValue);
  }
  @Override
  public long allocationSize(ChainSettingsMap value) {
      var builtinValue = value.value();
      return FfiConverterMapStringTypeChainSettings.INSTANCE.allocationSize(builtinValue);
  }
  @Override
  public void write(ChainSettingsMap value, java.nio.ByteBuffer buf) {
      var builtinValue = value.value();
      FfiConverterMapStringTypeChainSettings.INSTANCE.write(builtinValue, buf);
  }
}




