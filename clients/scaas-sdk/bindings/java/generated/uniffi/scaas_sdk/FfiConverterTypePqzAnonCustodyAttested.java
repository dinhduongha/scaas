package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonCustodyAttested implements FfiConverterRustBuffer<PqzAnonCustodyAttested> {
  INSTANCE;

  @Override
  public PqzAnonCustodyAttested read(java.nio.ByteBuffer buf) {
    return new PqzAnonCustodyAttested(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonCustodyAttestation.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonCustodyAttested value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.shown()) +
            FfiConverterOptionalTypePqzAnonCustodyAttestation.INSTANCE.allocationSize(value.attestation())
      );
  }

  @Override
  public void write(PqzAnonCustodyAttested value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.shown(), buf);
      FfiConverterOptionalTypePqzAnonCustodyAttestation.INSTANCE.write(value.attestation(), buf);
  }
}



