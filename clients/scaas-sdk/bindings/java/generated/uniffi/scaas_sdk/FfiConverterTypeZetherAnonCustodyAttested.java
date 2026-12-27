package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonCustodyAttested implements FfiConverterRustBuffer<ZetherAnonCustodyAttested> {
  INSTANCE;

  @Override
  public ZetherAnonCustodyAttested read(java.nio.ByteBuffer buf) {
    return new ZetherAnonCustodyAttested(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAnonCustodyAttestation.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonCustodyAttested value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.shown()) +
            FfiConverterOptionalTypeZetherAnonCustodyAttestation.INSTANCE.allocationSize(value.attestation())
      );
  }

  @Override
  public void write(ZetherAnonCustodyAttested value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.shown(), buf);
      FfiConverterOptionalTypeZetherAnonCustodyAttestation.INSTANCE.write(value.attestation(), buf);
  }
}



