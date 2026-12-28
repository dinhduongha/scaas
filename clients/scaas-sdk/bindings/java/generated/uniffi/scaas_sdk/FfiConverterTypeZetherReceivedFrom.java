package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherReceivedFrom implements FfiConverterRustBuffer<ZetherReceivedFrom> {
    INSTANCE;

    @Override
    public ZetherReceivedFrom read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherReceivedFrom.Shield(FfiConverterString.INSTANCE.read(buf),
          FfiConverterLong.INSTANCE.read(buf)
          );
        case 2 -> new ZetherReceivedFrom.Transfer(FfiConverterString.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterLong.INSTANCE.read(buf),
          FfiConverterInteger.INSTANCE.read(buf),
          FfiConverterByte.INSTANCE.read(buf)
          );
        case 3 -> new ZetherReceivedFrom.Pool(FfiConverterString.INSTANCE.read(buf),
          FfiConverterByte.INSTANCE.read(buf),
          FfiConverterByte.INSTANCE.read(buf)
          );
        case 4 -> new ZetherReceivedFrom.Ragequit(FfiConverterString.INSTANCE.read(buf),
          FfiConverterInteger.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf)
          );
        case 5 -> new ZetherReceivedFrom.Unresolved(FfiConverterString.INSTANCE.read(buf),
          FfiConverterBoolean.INSTANCE.read(buf)
          );
        case 6 -> new ZetherReceivedFrom.Unopened();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherReceivedFrom value) {
        return switch (value) {
          case ZetherReceivedFrom.Shield(var payer, var block) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(payer)
            + FfiConverterLong.INSTANCE.allocationSize(block));
          case ZetherReceivedFrom.Transfer(var entryRef, var fromUa, var sendCounter, var leg, var taxClass) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(entryRef)
            + FfiConverterString.INSTANCE.allocationSize(fromUa)
            + FfiConverterLong.INSTANCE.allocationSize(sendCounter)
            + FfiConverterInteger.INSTANCE.allocationSize(leg)
            + FfiConverterByte.INSTANCE.allocationSize(taxClass));
          case ZetherReceivedFrom.Pool(var nullifier, var kind, var taxClass) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(nullifier)
            + FfiConverterByte.INSTANCE.allocationSize(kind)
            + FfiConverterByte.INSTANCE.allocationSize(taxClass));
          case ZetherReceivedFrom.Ragequit(var nullifier, var depositIndex, var label) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(nullifier)
            + FfiConverterInteger.INSTANCE.allocationSize(depositIndex)
            + FfiConverterString.INSTANCE.allocationSize(label));
          case ZetherReceivedFrom.Unresolved(var word, var both) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(word)
            + FfiConverterBoolean.INSTANCE.allocationSize(both));
          case ZetherReceivedFrom.Unopened() ->
            (4L);
        };
    }

    @Override
    public void write(ZetherReceivedFrom value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherReceivedFrom.Shield(var payer, var block) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(payer, buf);
          FfiConverterLong.INSTANCE.write(block, buf);
        }
        case ZetherReceivedFrom.Transfer(var entryRef, var fromUa, var sendCounter, var leg, var taxClass) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(entryRef, buf);
          FfiConverterString.INSTANCE.write(fromUa, buf);
          FfiConverterLong.INSTANCE.write(sendCounter, buf);
          FfiConverterInteger.INSTANCE.write(leg, buf);
          FfiConverterByte.INSTANCE.write(taxClass, buf);
        }
        case ZetherReceivedFrom.Pool(var nullifier, var kind, var taxClass) -> {
          buf.putInt(3);
          FfiConverterString.INSTANCE.write(nullifier, buf);
          FfiConverterByte.INSTANCE.write(kind, buf);
          FfiConverterByte.INSTANCE.write(taxClass, buf);
        }
        case ZetherReceivedFrom.Ragequit(var nullifier, var depositIndex, var label) -> {
          buf.putInt(4);
          FfiConverterString.INSTANCE.write(nullifier, buf);
          FfiConverterInteger.INSTANCE.write(depositIndex, buf);
          FfiConverterString.INSTANCE.write(label, buf);
        }
        case ZetherReceivedFrom.Unresolved(var word, var both) -> {
          buf.putInt(5);
          FfiConverterString.INSTANCE.write(word, buf);
          FfiConverterBoolean.INSTANCE.write(both, buf);
        }
        case ZetherReceivedFrom.Unopened() -> {
          buf.putInt(6);
        }
      };
    }
}





