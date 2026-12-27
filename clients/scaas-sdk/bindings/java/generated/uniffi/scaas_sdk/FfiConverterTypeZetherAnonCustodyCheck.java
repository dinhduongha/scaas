package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonCustodyCheck implements FfiConverterRustBuffer<ZetherAnonCustodyCheck> {
  INSTANCE;

  @Override
  public ZetherAnonCustodyCheck read(java.nio.ByteBuffer buf) {
    return new ZetherAnonCustodyCheck(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonCustodyRecord.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonCustodyAttestation.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonCustodyCheck value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.msig()) +
            FfiConverterTypeZetherAnonCustodyRecord.INSTANCE.allocationSize(value.record()) +
            FfiConverterTypeZetherAnonCustodyAttestation.INSTANCE.allocationSize(value.attestation()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.approve())
      );
  }

  @Override
  public void write(ZetherAnonCustodyCheck value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.msig(), buf);
      FfiConverterTypeZetherAnonCustodyRecord.INSTANCE.write(value.record(), buf);
      FfiConverterTypeZetherAnonCustodyAttestation.INSTANCE.write(value.attestation(), buf);
      FfiConverterBoolean.INSTANCE.write(value.approve(), buf);
  }
}



