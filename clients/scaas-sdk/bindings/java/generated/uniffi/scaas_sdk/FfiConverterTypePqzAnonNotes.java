package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonNotes implements FfiConverterRustBuffer<PqzAnonNotes> {
  INSTANCE;

  @Override
  public PqzAnonNotes read(java.nio.ByteBuffer buf) {
    return new PqzAnonNotes(
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzAnonNote.INSTANCE.read(buf),
      FfiConverterInt32Array.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonNotes value) {
      return (
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterSequenceTypePqzAnonNote.INSTANCE.allocationSize(value.notes()) +
            FfiConverterInt32Array.INSTANCE.allocationSize(value.aspRefused())
      );
  }

  @Override
  public void write(PqzAnonNotes value, java.nio.ByteBuffer buf) {
      FfiConverterOptionalLong.INSTANCE.write(value.block(), buf);
      FfiConverterSequenceTypePqzAnonNote.INSTANCE.write(value.notes(), buf);
      FfiConverterInt32Array.INSTANCE.write(value.aspRefused(), buf);
  }
}



