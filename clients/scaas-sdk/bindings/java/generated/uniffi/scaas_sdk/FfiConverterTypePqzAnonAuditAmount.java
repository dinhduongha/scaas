package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAuditAmount implements FfiConverterRustBuffer<PqzAnonAuditAmount> {
    INSTANCE;

    @Override
    public PqzAnonAuditAmount read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonAuditAmount.Public(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new PqzAnonAuditAmount.Value(FfiConverterString.INSTANCE.read(buf)
          );
        case 3 -> new PqzAnonAuditAmount.Absent();
        case 4 -> new PqzAnonAuditAmount.Pending();
        case 5 -> new PqzAnonAuditAmount.NotThisKey();
        case 6 -> new PqzAnonAuditAmount.Taxed(FfiConverterSequenceTypePqzAuditLeg.INSTANCE.read(buf),
          FfiConverterTypePqzAuditTax.INSTANCE.read(buf)
          );
        case 7 -> new PqzAnonAuditAmount.Refused();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonAuditAmount value) {
        return switch (value) {
          case PqzAnonAuditAmount.Public(var amount) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(amount));
          case PqzAnonAuditAmount.Value(var amount) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(amount));
          case PqzAnonAuditAmount.Absent() ->
            (4L);
          case PqzAnonAuditAmount.Pending() ->
            (4L);
          case PqzAnonAuditAmount.NotThisKey() ->
            (4L);
          case PqzAnonAuditAmount.Taxed(var legs, var tax) ->
            (4L
            + FfiConverterSequenceTypePqzAuditLeg.INSTANCE.allocationSize(legs)
            + FfiConverterTypePqzAuditTax.INSTANCE.allocationSize(tax));
          case PqzAnonAuditAmount.Refused() ->
            (4L);
        };
    }

    @Override
    public void write(PqzAnonAuditAmount value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonAuditAmount.Public(var amount) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(amount, buf);
        }
        case PqzAnonAuditAmount.Value(var amount) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(amount, buf);
        }
        case PqzAnonAuditAmount.Absent() -> {
          buf.putInt(3);
        }
        case PqzAnonAuditAmount.Pending() -> {
          buf.putInt(4);
        }
        case PqzAnonAuditAmount.NotThisKey() -> {
          buf.putInt(5);
        }
        case PqzAnonAuditAmount.Taxed(var legs, var tax) -> {
          buf.putInt(6);
          FfiConverterSequenceTypePqzAuditLeg.INSTANCE.write(legs, buf);
          FfiConverterTypePqzAuditTax.INSTANCE.write(tax, buf);
        }
        case PqzAnonAuditAmount.Refused() -> {
          buf.putInt(7);
        }
      };
    }
}





