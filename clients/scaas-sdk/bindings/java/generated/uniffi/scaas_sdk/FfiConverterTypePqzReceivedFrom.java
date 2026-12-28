package uniffi.scaas_sdk;


public enum FfiConverterTypePqzReceivedFrom implements FfiConverterRustBuffer<PqzReceivedFrom> {
    INSTANCE;

    @Override
    public PqzReceivedFrom read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzReceivedFrom.Shield(FfiConverterSequenceTypePqzShieldPayer.INSTANCE.read(buf),
          FfiConverterInteger.INSTANCE.read(buf)
          );
        case 2 -> new PqzReceivedFrom.Transfer(FfiConverterString.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterLong.INSTANCE.read(buf),
          FfiConverterInteger.INSTANCE.read(buf),
          FfiConverterOptionalTypePqzReceivedTax.INSTANCE.read(buf)
          );
        case 3 -> new PqzReceivedFrom.Pool(FfiConverterString.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterOptionalTypePqzReceivedTax.INSTANCE.read(buf)
          );
        case 4 -> new PqzReceivedFrom.Unresolved(FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzReceivedFrom value) {
        return switch (value) {
          case PqzReceivedFrom.Shield(var payers, var total) ->
            (4L
            + FfiConverterSequenceTypePqzShieldPayer.INSTANCE.allocationSize(payers)
            + FfiConverterInteger.INSTANCE.allocationSize(total));
          case PqzReceivedFrom.Transfer(var entryRef, var fromUa, var sendCounter, var leg, var tax) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(entryRef)
            + FfiConverterString.INSTANCE.allocationSize(fromUa)
            + FfiConverterLong.INSTANCE.allocationSize(sendCounter)
            + FfiConverterInteger.INSTANCE.allocationSize(leg)
            + FfiConverterOptionalTypePqzReceivedTax.INSTANCE.allocationSize(tax));
          case PqzReceivedFrom.Pool(var entryRef, var nullifier, var tax) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(entryRef)
            + FfiConverterString.INSTANCE.allocationSize(nullifier)
            + FfiConverterOptionalTypePqzReceivedTax.INSTANCE.allocationSize(tax));
          case PqzReceivedFrom.Unresolved(var blob) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(blob));
        };
    }

    @Override
    public void write(PqzReceivedFrom value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzReceivedFrom.Shield(var payers, var total) -> {
          buf.putInt(1);
          FfiConverterSequenceTypePqzShieldPayer.INSTANCE.write(payers, buf);
          FfiConverterInteger.INSTANCE.write(total, buf);
        }
        case PqzReceivedFrom.Transfer(var entryRef, var fromUa, var sendCounter, var leg, var tax) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(entryRef, buf);
          FfiConverterString.INSTANCE.write(fromUa, buf);
          FfiConverterLong.INSTANCE.write(sendCounter, buf);
          FfiConverterInteger.INSTANCE.write(leg, buf);
          FfiConverterOptionalTypePqzReceivedTax.INSTANCE.write(tax, buf);
        }
        case PqzReceivedFrom.Pool(var entryRef, var nullifier, var tax) -> {
          buf.putInt(3);
          FfiConverterString.INSTANCE.write(entryRef, buf);
          FfiConverterString.INSTANCE.write(nullifier, buf);
          FfiConverterOptionalTypePqzReceivedTax.INSTANCE.write(tax, buf);
        }
        case PqzReceivedFrom.Unresolved(var blob) -> {
          buf.putInt(4);
          FfiConverterString.INSTANCE.write(blob, buf);
        }
      };
    }
}





