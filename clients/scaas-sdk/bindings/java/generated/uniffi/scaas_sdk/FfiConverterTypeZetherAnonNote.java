package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonNote implements FfiConverterRustBuffer<ZetherAnonNote> {
  INSTANCE;

  @Override
  public ZetherAnonNote read(java.nio.ByteBuffer buf) {
    return new ZetherAnonNote(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAmount.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonAmount.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonNoteState.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAnonExit.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonNote value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.root()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.position()) +
            FfiConverterString.INSTANCE.allocationSize(value.label()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.depositor()) +
            FfiConverterTypeZetherAnonAmount.INSTANCE.allocationSize(value.value()) +
            FfiConverterTypeZetherAnonAmount.INSTANCE.allocationSize(value.liveValue()) +
            FfiConverterTypeZetherAnonNoteState.INSTANCE.allocationSize(value.state()) +
            FfiConverterOptionalTypeZetherAnonExit.INSTANCE.allocationSize(value.exit()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.kemVersion())
      );
  }

  @Override
  public void write(ZetherAnonNote value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.root(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.position(), buf);
      FfiConverterString.INSTANCE.write(value.label(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.depositor(), buf);
      FfiConverterTypeZetherAnonAmount.INSTANCE.write(value.value(), buf);
      FfiConverterTypeZetherAnonAmount.INSTANCE.write(value.liveValue(), buf);
      FfiConverterTypeZetherAnonNoteState.INSTANCE.write(value.state(), buf);
      FfiConverterOptionalTypeZetherAnonExit.INSTANCE.write(value.exit(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.kemVersion(), buf);
  }
}



