package uniffi.scaas_sdk;


public enum FfiConverterTypeInvoiceSigner implements FfiConverterRustBuffer<InvoiceSigner> {
    INSTANCE;

    @Override
    public InvoiceSigner read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new InvoiceSigner.Zether(FfiConverterString.INSTANCE.read(buf),
          FfiConverterInteger.INSTANCE.read(buf)
          );
        case 2 -> new InvoiceSigner.Holder(FfiConverterTypeKeyRef.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(InvoiceSigner value) {
        return switch (value) {
          case InvoiceSigner.Zether(var seed, var account) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(seed)
            + FfiConverterInteger.INSTANCE.allocationSize(account));
          case InvoiceSigner.Holder(var key) ->
            (4L
            + FfiConverterTypeKeyRef.INSTANCE.allocationSize(key));
        };
    }

    @Override
    public void write(InvoiceSigner value, java.nio.ByteBuffer buf) {
      switch (value) {
        case InvoiceSigner.Zether(var seed, var account) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(seed, buf);
          FfiConverterInteger.INSTANCE.write(account, buf);
        }
        case InvoiceSigner.Holder(var key) -> {
          buf.putInt(2);
          FfiConverterTypeKeyRef.INSTANCE.write(key, buf);
        }
      };
    }
}





