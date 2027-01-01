package uniffi.scaas_sdk;


public enum FfiConverterTypePqzReceived implements FfiConverterRustBuffer<PqzReceived> {
  INSTANCE;

  @Override
  public PqzReceived read(java.nio.ByteBuffer buf) {
    return new PqzReceived(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzUnread.INSTANCE.read(buf),
      FfiConverterTypePqzReceivedFrom.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzSecondAuditorOf.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzReceived value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.keyVersion()) +
            FfiConverterLong.INSTANCE.allocationSize(value.index()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterOptionalTypePqzUnread.INSTANCE.allocationSize(value.unread()) +
            FfiConverterTypePqzReceivedFrom.INSTANCE.allocationSize(value.from()) +
            FfiConverterOptionalTypePqzSecondAuditorOf.INSTANCE.allocationSize(value.secondAuditor())
      );
  }

  @Override
  public void write(PqzReceived value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.keyVersion(), buf);
      FfiConverterLong.INSTANCE.write(value.index(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.amount(), buf);
      FfiConverterOptionalTypePqzUnread.INSTANCE.write(value.unread(), buf);
      FfiConverterTypePqzReceivedFrom.INSTANCE.write(value.from(), buf);
      FfiConverterOptionalTypePqzSecondAuditorOf.INSTANCE.write(value.secondAuditor(), buf);
  }
}



