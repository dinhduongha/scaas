package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxReceivedRequest implements FfiConverterRustBuffer<PqzTaxReceivedRequest> {
  INSTANCE;

  @Override
  public PqzTaxReceivedRequest read(java.nio.ByteBuffer buf) {
    return new PqzTaxReceivedRequest(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxReceivedRequest value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterLong.INSTANCE.allocationSize(value.fromBlock()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.toBlock())
      );
  }

  @Override
  public void write(PqzTaxReceivedRequest value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterLong.INSTANCE.write(value.fromBlock(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.toBlock(), buf);
  }
}



