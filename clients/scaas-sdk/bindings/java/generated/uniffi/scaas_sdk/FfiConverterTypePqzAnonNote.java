package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonNote implements FfiConverterRustBuffer<PqzAnonNote> {
  INSTANCE;

  @Override
  public PqzAnonNote read(java.nio.ByteBuffer buf) {
    return new PqzAnonNote(
      FfiConverterTypePqzAnonNoteId.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterTypePqzAnonAmount.INSTANCE.read(buf),
      FfiConverterTypePqzAnonAmount.INSTANCE.read(buf),
      FfiConverterTypePqzAnonNoteState.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonApart.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonExit.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzAnonSpend.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonNote value) {
      return (
            FfiConverterTypePqzAnonNoteId.INSTANCE.allocationSize(value.id()) +
            FfiConverterLong.INSTANCE.allocationSize(value.depositNo()) +
            FfiConverterString.INSTANCE.allocationSize(value.depositor()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.position()) +
            FfiConverterTypePqzAnonAmount.INSTANCE.allocationSize(value.value()) +
            FfiConverterTypePqzAnonAmount.INSTANCE.allocationSize(value.liveValue()) +
            FfiConverterTypePqzAnonNoteState.INSTANCE.allocationSize(value.state()) +
            FfiConverterOptionalTypePqzAnonApart.INSTANCE.allocationSize(value.apart()) +
            FfiConverterOptionalTypePqzAnonExit.INSTANCE.allocationSize(value.exit()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.kemVersion()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.k()) +
            FfiConverterSequenceTypePqzAnonSpend.INSTANCE.allocationSize(value.spends())
      );
  }

  @Override
  public void write(PqzAnonNote value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzAnonNoteId.INSTANCE.write(value.id(), buf);
      FfiConverterLong.INSTANCE.write(value.depositNo(), buf);
      FfiConverterString.INSTANCE.write(value.depositor(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.position(), buf);
      FfiConverterTypePqzAnonAmount.INSTANCE.write(value.value(), buf);
      FfiConverterTypePqzAnonAmount.INSTANCE.write(value.liveValue(), buf);
      FfiConverterTypePqzAnonNoteState.INSTANCE.write(value.state(), buf);
      FfiConverterOptionalTypePqzAnonApart.INSTANCE.write(value.apart(), buf);
      FfiConverterOptionalTypePqzAnonExit.INSTANCE.write(value.exit(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.kemVersion(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.k(), buf);
      FfiConverterSequenceTypePqzAnonSpend.INSTANCE.write(value.spends(), buf);
  }
}



