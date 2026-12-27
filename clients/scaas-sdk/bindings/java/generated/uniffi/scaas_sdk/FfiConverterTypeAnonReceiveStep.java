package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonReceiveStep implements FfiConverterRustBuffer<AnonReceiveStep> {
    INSTANCE;

    @Override
    public AnonReceiveStep read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new AnonReceiveStep.PublishKem(FfiConverterLong.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new AnonReceiveStep.Request(FfiConverterLong.INSTANCE.read(buf),
          FfiConverterInteger.INSTANCE.read(buf)
          );
        case 3 -> new AnonReceiveStep.PublishRequest(FfiConverterLong.INSTANCE.read(buf),
          FfiConverterInteger.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(AnonReceiveStep value) {
        return switch (value) {
          case AnonReceiveStep.PublishKem(var version, var kemPkHash) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(version)
            + FfiConverterString.INSTANCE.allocationSize(kemPkHash));
          case AnonReceiveStep.Request(var version, var k) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(version)
            + FfiConverterInteger.INSTANCE.allocationSize(k));
          case AnonReceiveStep.PublishRequest(var version, var k, var kemPkHash) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(version)
            + FfiConverterInteger.INSTANCE.allocationSize(k)
            + FfiConverterString.INSTANCE.allocationSize(kemPkHash));
        };
    }

    @Override
    public void write(AnonReceiveStep value, java.nio.ByteBuffer buf) {
      switch (value) {
        case AnonReceiveStep.PublishKem(var version, var kemPkHash) -> {
          buf.putInt(1);
          FfiConverterLong.INSTANCE.write(version, buf);
          FfiConverterString.INSTANCE.write(kemPkHash, buf);
        }
        case AnonReceiveStep.Request(var version, var k) -> {
          buf.putInt(2);
          FfiConverterLong.INSTANCE.write(version, buf);
          FfiConverterInteger.INSTANCE.write(k, buf);
        }
        case AnonReceiveStep.PublishRequest(var version, var k, var kemPkHash) -> {
          buf.putInt(3);
          FfiConverterLong.INSTANCE.write(version, buf);
          FfiConverterInteger.INSTANCE.write(k, buf);
          FfiConverterString.INSTANCE.write(kemPkHash, buf);
        }
      };
    }
}





