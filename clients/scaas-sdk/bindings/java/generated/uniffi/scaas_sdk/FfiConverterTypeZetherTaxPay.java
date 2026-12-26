package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxPay implements FfiConverterRustBuffer<ZetherTaxPay> {
    INSTANCE;

    @Override
    public ZetherTaxPay read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherTaxPay.Amounts(FfiConverterString.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterByte.INSTANCE.read(buf)
          );
        case 2 -> new ZetherTaxPay.Invoice(FfiConverterTypeIssuedInvoice.INSTANCE.read(buf),
          FfiConverterTypeInvoiceChoice.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherTaxPay value) {
        return switch (value) {
          case ZetherTaxPay.Amounts(var payee, var net, var tax, var _class) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(payee)
            + FfiConverterString.INSTANCE.allocationSize(net)
            + FfiConverterString.INSTANCE.allocationSize(tax)
            + FfiConverterByte.INSTANCE.allocationSize(_class));
          case ZetherTaxPay.Invoice(var invoice, var choice) ->
            (4L
            + FfiConverterTypeIssuedInvoice.INSTANCE.allocationSize(invoice)
            + FfiConverterTypeInvoiceChoice.INSTANCE.allocationSize(choice));
        };
    }

    @Override
    public void write(ZetherTaxPay value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherTaxPay.Amounts(var payee, var net, var tax, var _class) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(payee, buf);
          FfiConverterString.INSTANCE.write(net, buf);
          FfiConverterString.INSTANCE.write(tax, buf);
          FfiConverterByte.INSTANCE.write(_class, buf);
        }
        case ZetherTaxPay.Invoice(var invoice, var choice) -> {
          buf.putInt(2);
          FfiConverterTypeIssuedInvoice.INSTANCE.write(invoice, buf);
          FfiConverterTypeInvoiceChoice.INSTANCE.write(choice, buf);
        }
      };
    }
}





