package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonCustodyCheck implements FfiConverterRustBuffer<PqzAnonCustodyCheck> {
  INSTANCE;

  @Override
  public PqzAnonCustodyCheck read(java.nio.ByteBuffer buf) {
    return new PqzAnonCustodyCheck(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonCustodyRecord.INSTANCE.read(buf),
      FfiConverterTypePqzAnonCustodyAttestation.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonCustodyCheck value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.msig()) +
            FfiConverterTypePqzAnonCustodyRecord.INSTANCE.allocationSize(value.record()) +
            FfiConverterTypePqzAnonCustodyAttestation.INSTANCE.allocationSize(value.attestation()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.approve())
      );
  }

  @Override
  public void write(PqzAnonCustodyCheck value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.msig(), buf);
      FfiConverterTypePqzAnonCustodyRecord.INSTANCE.write(value.record(), buf);
      FfiConverterTypePqzAnonCustodyAttestation.INSTANCE.write(value.attestation(), buf);
      FfiConverterBoolean.INSTANCE.write(value.approve(), buf);
  }
}



