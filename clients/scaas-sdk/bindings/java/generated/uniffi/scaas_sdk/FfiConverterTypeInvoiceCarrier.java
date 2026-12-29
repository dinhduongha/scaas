package uniffi.scaas_sdk;


public enum FfiConverterTypeInvoiceCarrier implements FfiConverterRustBuffer<InvoiceCarrier> {
    INSTANCE;

    @Override
    public InvoiceCarrier read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new InvoiceCarrier.Text(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new InvoiceCarrier.File(FfiConverterString.INSTANCE.read(buf)
          );
        case 3 -> new InvoiceCarrier.Chat(FfiConverterSequenceString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(InvoiceCarrier value) {
        return switch (value) {
          case InvoiceCarrier.Text(var text) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(text));
          case InvoiceCarrier.File(var text) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(text));
          case InvoiceCarrier.Chat(var parts) ->
            (4L
            + FfiConverterSequenceString.INSTANCE.allocationSize(parts));
        };
    }

    @Override
    public void write(InvoiceCarrier value, java.nio.ByteBuffer buf) {
      switch (value) {
        case InvoiceCarrier.Text(var text) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(text, buf);
        }
        case InvoiceCarrier.File(var text) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(text, buf);
        }
        case InvoiceCarrier.Chat(var parts) -> {
          buf.putInt(3);
          FfiConverterSequenceString.INSTANCE.write(parts, buf);
        }
      };
    }
}





