package io.github.yuandevteam.vole

// JNI names are exported by the Release Android Core.
object NativeVole {
    init { System.loadLibrary("vole") }
    @JvmStatic external fun nativeInvoke(request: ByteArray): ByteArray
    @JvmStatic external fun nativeRegisterProtectController(controller: Any): Boolean
    @JvmStatic external fun nativeUnregisterProtectController(): Boolean
}
