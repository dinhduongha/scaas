package uniffi.scaas_sdk;


public enum FfiConverterSequenceTypeZetherAnonAuditLeg implements FfiConverterRustBuffer<java.util.List<ZetherAnonAuditLeg>> {
  INSTANCE;

  @Override
  public java.util.List<ZetherAnonAuditLeg> read(java.nio.ByteBuffer buf) {
    int len = buf.getInt();
    return java.util.stream.IntStream.range(0, len).mapToObj(_i -> FfiConverterTypeZetherAnonAuditLeg.INSTANCE.read(buf)).toList();
  }

  @Override
  public long allocationSize(java.util.List<ZetherAnonAuditLeg> value) {
    long sizeForLength = 4L;
    long sizeForItems = value.stream().mapToLong(inner -> FfiConverterTypeZetherAnonAuditLeg.INSTANCE.allocationSize(inner)).sum();
    return sizeForLength + sizeForItems;
  }

  @Override
  public void write(java.util.List<ZetherAnonAuditLeg> value, java.nio.ByteBuffer buf) {
    buf.putInt(value.size());
    value.forEach(inner -> FfiConverterTypeZetherAnonAuditLeg.INSTANCE.write(inner, buf));
  }
}



