package uniffi.scaas_sdk;


// Put the implementation in an object so we don't pollute the top-level namespace
public class UniffiCallbackInterfaceProfileKeychain {
    public static final UniffiCallbackInterfaceProfileKeychain INSTANCE = new UniffiCallbackInterfaceProfileKeychain();
    java.lang.foreign.MemorySegment vtable;

    UniffiCallbackInterfaceProfileKeychain() {
        // Use Arena.global() for vtable and upcall stubs — they live for the program lifetime.
        // Arena.ofAuto() stubs can be GC'd since storing an address in a struct doesn't
        // prevent the Arena from being collected.
        vtable = java.lang.foreign.Arena.global().allocate(UniffiVTableCallbackInterfaceProfileKeychain.LAYOUT);
        UniffiVTableCallbackInterfaceProfileKeychain.setuniffiFree(vtable, UniffiCallbackInterfaceFree.toUpcallStub(UniffiFree.INSTANCE, java.lang.foreign.Arena.global()));
        UniffiVTableCallbackInterfaceProfileKeychain.setuniffiClone(vtable, UniffiCallbackInterfaceClone.toUpcallStub(UniffiClone.INSTANCE, java.lang.foreign.Arena.global()));
        UniffiVTableCallbackInterfaceProfileKeychain.setget(vtable, UniffiCallbackInterfaceProfileKeychainMethod0.toUpcallStub(GetCallback.INSTANCE, java.lang.foreign.Arena.global()));
        UniffiVTableCallbackInterfaceProfileKeychain.setput(vtable, UniffiCallbackInterfaceProfileKeychainMethod1.toUpcallStub(PutCallback.INSTANCE, java.lang.foreign.Arena.global()));
        UniffiVTableCallbackInterfaceProfileKeychain.setremove(vtable, UniffiCallbackInterfaceProfileKeychainMethod2.toUpcallStub(RemoveCallback.INSTANCE, java.lang.foreign.Arena.global()));
    }

    // Registers the foreign callback with the Rust side.
    void register() {
        UniffiLib.uniffi_scaas_sdk_fn_init_callback_vtable_profilekeychain(vtable);
    }
    
    public static final class GetCallback implements UniffiCallbackInterfaceProfileKeychainMethod0.Fn {
        public static final GetCallback INSTANCE = new GetCallback();
        private GetCallback() {}

        @Override
        public void callback(long uniffiHandle,java.lang.foreign.MemorySegment name,java.lang.foreign.MemorySegment uniffiOutReturn,java.lang.foreign.MemorySegment uniffiCallStatus) {
            uniffiCallStatus = uniffiCallStatus.reinterpret(UniffiRustCallStatus.LAYOUT.byteSize());
            var uniffiObj = FfiConverterTypeProfileKeychain.INSTANCE.handleMap.get(uniffiHandle);
            java.util.concurrent.Callable<byte[]> makeCall = () -> {
                return uniffiObj.get(
                    FfiConverterString.INSTANCE.lift(name)
                );
                
            };
            java.util.function.Consumer<byte[]> writeReturn = (byte[] uniffiValue) -> {
                java.lang.foreign.MemorySegment outReturn = uniffiOutReturn.reinterpret(RustBuffer.LAYOUT.byteSize());
                java.lang.foreign.MemorySegment lowered = FfiConverterOptionalByteArray.INSTANCE.lower(uniffiValue);
                java.lang.foreign.MemorySegment.copy(lowered, 0, outReturn, 0, RustBuffer.LAYOUT.byteSize());
            };
            UniffiHelpers.uniffiTraitInterfaceCallWithError(
                uniffiCallStatus,
                makeCall,
                writeReturn,
                (StoreException e) -> { return FfiConverterTypeStoreError.INSTANCE.lower(e); },
                StoreException.class
            );
        }
    }
    
    public static final class PutCallback implements UniffiCallbackInterfaceProfileKeychainMethod1.Fn {
        public static final PutCallback INSTANCE = new PutCallback();
        private PutCallback() {}

        @Override
        public void callback(long uniffiHandle,java.lang.foreign.MemorySegment name,java.lang.foreign.MemorySegment bytes,java.lang.foreign.MemorySegment uniffiOutReturn,java.lang.foreign.MemorySegment uniffiCallStatus) {
            uniffiCallStatus = uniffiCallStatus.reinterpret(UniffiRustCallStatus.LAYOUT.byteSize());
            var uniffiObj = FfiConverterTypeProfileKeychain.INSTANCE.handleMap.get(uniffiHandle);
            java.util.concurrent.Callable<java.lang.Void> makeCall = () -> {
                uniffiObj.put(
                    FfiConverterString.INSTANCE.lift(name),
                    FfiConverterByteArray.INSTANCE.lift(bytes)
                );
                return null;
            };
            java.util.function.Consumer<java.lang.Void> writeReturn = (nothing) -> {};
            UniffiHelpers.uniffiTraitInterfaceCallWithError(
                uniffiCallStatus,
                makeCall,
                writeReturn,
                (StoreException e) -> { return FfiConverterTypeStoreError.INSTANCE.lower(e); },
                StoreException.class
            );
        }
    }
    
    public static final class RemoveCallback implements UniffiCallbackInterfaceProfileKeychainMethod2.Fn {
        public static final RemoveCallback INSTANCE = new RemoveCallback();
        private RemoveCallback() {}

        @Override
        public void callback(long uniffiHandle,java.lang.foreign.MemorySegment name,java.lang.foreign.MemorySegment uniffiOutReturn,java.lang.foreign.MemorySegment uniffiCallStatus) {
            uniffiCallStatus = uniffiCallStatus.reinterpret(UniffiRustCallStatus.LAYOUT.byteSize());
            var uniffiObj = FfiConverterTypeProfileKeychain.INSTANCE.handleMap.get(uniffiHandle);
            java.util.concurrent.Callable<java.lang.Void> makeCall = () -> {
                uniffiObj.remove(
                    FfiConverterString.INSTANCE.lift(name)
                );
                return null;
            };
            java.util.function.Consumer<java.lang.Void> writeReturn = (nothing) -> {};
            UniffiHelpers.uniffiTraitInterfaceCallWithError(
                uniffiCallStatus,
                makeCall,
                writeReturn,
                (StoreException e) -> { return FfiConverterTypeStoreError.INSTANCE.lower(e); },
                StoreException.class
            );
        }
    }

    public static class UniffiFree implements UniffiCallbackInterfaceFree.Fn {
        public static final UniffiFree INSTANCE = new UniffiFree();

        private UniffiFree() {}

        @Override
        public void callback(long handle) {
            FfiConverterTypeProfileKeychain.INSTANCE.handleMap.remove(handle);
        }
    }

    public static class UniffiClone implements UniffiCallbackInterfaceClone.Fn {
        public static final UniffiClone INSTANCE = new UniffiClone();

        private UniffiClone() {}

        @Override
        public long callback(long handle) {
            return FfiConverterTypeProfileKeychain.INSTANCE.handleMap.clone(handle);
        }
    }
}

