package uniffi.scaas_sdk;

public enum FfiConverterOptionalTypePqzAnonCustodyAttestation implements FfiConverterRustBuffer<PqzAnonCustodyAttestation> {
  INSTANCE;

  @Override
  public PqzAnonCustodyAttestation read(java.nio.ByteBuffer buf) {
    if (buf.get() == (byte)0) {
      return null;
    }
    return FfiConverterTypePqzAnonCustodyAttestation.INSTANCE.read(buf);
  }

  @Override
  public long allocationSize(PqzAnonCustodyAttestation value) {
    if (value == null) {
      return 1L;
    } else {
      return 1L + FfiConverterTypePqzAnonCustodyAttestation.INSTANCE.allocationSize(value);
    }
  }

  @Override
  public void write(PqzAnonCustodyAttestation value, java.nio.ByteBuffer buf) {
    if (value == null) {
      buf.put((byte)0);
    } else {
      buf.put((byte)1);
      FfiConverterTypePqzAnonCustodyAttestation.INSTANCE.write(value, buf);
    }
  }
}



