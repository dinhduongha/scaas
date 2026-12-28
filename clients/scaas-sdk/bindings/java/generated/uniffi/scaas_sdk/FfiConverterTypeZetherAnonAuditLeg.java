package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAuditLeg implements FfiConverter<ZetherAnonAuditLeg, java.lang.foreign.MemorySegment> {
  INSTANCE;
  @Override
  public ZetherAnonAuditLeg lift(java.lang.foreign.MemorySegment value) {
      var builtinValue = FfiConverterTypeZetherAnonAuditLegValue.INSTANCE.lift(value);
      return new ZetherAnonAuditLeg(builtinValue);
  }
  @Override
  public java.lang.foreign.MemorySegment lower(ZetherAnonAuditLeg value) {
      var builtinValue = value.value();
      return FfiConverterTypeZetherAnonAuditLegValue.INSTANCE.lower(builtinValue);
  }
  @Override
  public ZetherAnonAuditLeg read(java.nio.ByteBuffer buf) {
      var builtinValue = FfiConverterTypeZetherAnonAuditLegValue.INSTANCE.read(buf);
      return new ZetherAnonAuditLeg(builtinValue);
  }
  @Override
  public long allocationSize(ZetherAnonAuditLeg value) {
      var builtinValue = value.value();
      return FfiConverterTypeZetherAnonAuditLegValue.INSTANCE.allocationSize(builtinValue);
  }
  @Override
  public void write(ZetherAnonAuditLeg value, java.nio.ByteBuffer buf) {
      var builtinValue = value.value();
      FfiConverterTypeZetherAnonAuditLegValue.INSTANCE.write(builtinValue, buf);
  }
}


