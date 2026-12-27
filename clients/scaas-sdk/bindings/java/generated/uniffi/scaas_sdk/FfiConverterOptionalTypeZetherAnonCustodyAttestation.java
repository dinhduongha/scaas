package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypeZetherAnonCustodyAttestation implements FfiConverterRustBuffer<ZetherAnonCustodyAttestation> {
  INSTANCE;

  @Override
  public ZetherAnonCustodyAttestation read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypeZetherAnonCustodyAttestation.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(ZetherAnonCustodyAttestation value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypeZetherAnonCustodyAttestation.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(ZetherAnonCustodyAttestation value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypeZetherAnonCustodyAttestation.INSTANCE.write(value, buf);
    }
  }
}



