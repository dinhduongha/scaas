package uniffi.scaas_sdk;


public enum FfiConverterTypeSetting implements FfiConverterRustBuffer<Setting> {
    INSTANCE;

    @Override
    public Setting read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new Setting.Caps(FfiConverterOptionalString.INSTANCE.read(buf),
          FfiConverterTypeCaps.INSTANCE.read(buf)
          );
        case 2 -> new Setting.DefaultChain(FfiConverterString.INSTANCE.read(buf)
          );
        case 3 -> new Setting.StrictMajority(FfiConverterString.INSTANCE.read(buf)
          );
        case 4 -> new Setting.Endpoint(FfiConverterString.INSTANCE.read(buf),
          FfiConverterTypeEndpointList.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterOptionalString.INSTANCE.read(buf)
          );
        case 5 -> new Setting.First(FfiConverterString.INSTANCE.read(buf),
          FfiConverterTypeEndpointList.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf)
          );
        case 6 -> new Setting.IdleLock(FfiConverterLong.INSTANCE.read(buf)
          );
        case 7 -> new Setting.Clipboard();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(Setting value) {
        return switch (value) {
          case Setting.Caps(var chain, var caps) ->
            (4L
            + FfiConverterOptionalString.INSTANCE.allocationSize(chain)
            + FfiConverterTypeCaps.INSTANCE.allocationSize(caps));
          case Setting.DefaultChain(var v1) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(v1));
          case Setting.StrictMajority(var v1) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(v1));
          case Setting.Endpoint(var chain, var list, var label, var host) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(chain)
            + FfiConverterTypeEndpointList.INSTANCE.allocationSize(list)
            + FfiConverterString.INSTANCE.allocationSize(label)
            + FfiConverterOptionalString.INSTANCE.allocationSize(host));
          case Setting.First(var chain, var list, var label) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(chain)
            + FfiConverterTypeEndpointList.INSTANCE.allocationSize(list)
            + FfiConverterString.INSTANCE.allocationSize(label));
          case Setting.IdleLock(var v1) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(v1));
          case Setting.Clipboard() ->
            (4L);
        };
    }

    @Override
    public void write(Setting value, java.nio.ByteBuffer buf) {
      switch (value) {
        case Setting.Caps(var chain, var caps) -> {
          buf.putInt(1);
          FfiConverterOptionalString.INSTANCE.write(chain, buf);
          FfiConverterTypeCaps.INSTANCE.write(caps, buf);
        }
        case Setting.DefaultChain(var v1) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(v1, buf);
        }
        case Setting.StrictMajority(var v1) -> {
          buf.putInt(3);
          FfiConverterString.INSTANCE.write(v1, buf);
        }
        case Setting.Endpoint(var chain, var list, var label, var host) -> {
          buf.putInt(4);
          FfiConverterString.INSTANCE.write(chain, buf);
          FfiConverterTypeEndpointList.INSTANCE.write(list, buf);
          FfiConverterString.INSTANCE.write(label, buf);
          FfiConverterOptionalString.INSTANCE.write(host, buf);
        }
        case Setting.First(var chain, var list, var label) -> {
          buf.putInt(5);
          FfiConverterString.INSTANCE.write(chain, buf);
          FfiConverterTypeEndpointList.INSTANCE.write(list, buf);
          FfiConverterString.INSTANCE.write(label, buf);
        }
        case Setting.IdleLock(var v1) -> {
          buf.putInt(6);
          FfiConverterLong.INSTANCE.write(v1, buf);
        }
        case Setting.Clipboard() -> {
          buf.putInt(7);
        }
      };
    }
}





