package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonCustodyAttestation implements FfiConverterRustBuffer<ZetherAnonCustodyAttestation> {
  INSTANCE;

  @Override
  public ZetherAnonCustodyAttestation read(java.nio.ByteBuffer buf) {
    return new ZetherAnonCustodyAttestation(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonCustodyAttestation value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.msig()) +
            FfiConverterString.INSTANCE.allocationSize(value.member()) +
            FfiConverterByte.INSTANCE.allocationSize(value.role()) +
            FfiConverterString.INSTANCE.allocationSize(value.recordDigest()) +
            FfiConverterString.INSTANCE.allocationSize(value.signature())
      );
  }

  @Override
  public void write(ZetherAnonCustodyAttestation value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.msig(), buf);
      FfiConverterString.INSTANCE.write(value.member(), buf);
      FfiConverterByte.INSTANCE.write(value.role(), buf);
      FfiConverterString.INSTANCE.write(value.recordDigest(), buf);
      FfiConverterString.INSTANCE.write(value.signature(), buf);
  }
}



