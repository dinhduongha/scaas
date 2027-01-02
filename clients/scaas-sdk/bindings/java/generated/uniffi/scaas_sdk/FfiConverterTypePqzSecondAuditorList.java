package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditorList implements FfiConverterRustBuffer<PqzSecondAuditorList> {
  INSTANCE;

  @Override
  public PqzSecondAuditorList read(java.nio.ByteBuffer buf) {
    return new PqzSecondAuditorList(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzSecondAuditorEntry.INSTANCE.read(buf),
      FfiConverterInt64Array.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondAuditorList value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chainUid()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterSequenceTypePqzSecondAuditorEntry.INSTANCE.allocationSize(value.entries()) +
            FfiConverterInt64Array.INSTANCE.allocationSize(value.refused()) +
            FfiConverterLong.INSTANCE.allocationSize(value.next()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.complete()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterString.INSTANCE.allocationSize(value.blockHash()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.sources())
      );
  }

  @Override
  public void write(PqzSecondAuditorList value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chainUid(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterSequenceTypePqzSecondAuditorEntry.INSTANCE.write(value.entries(), buf);
      FfiConverterInt64Array.INSTANCE.write(value.refused(), buf);
      FfiConverterLong.INSTANCE.write(value.next(), buf);
      FfiConverterBoolean.INSTANCE.write(value.complete(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterString.INSTANCE.write(value.blockHash(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.sources(), buf);
  }
}



