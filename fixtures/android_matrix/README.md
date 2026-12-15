# Android matrix host

Use the benchmark checkout on the wired Mac. The build uses an ARM64 Android
toolchain, cargo-ndk, the Android SDK and Gradle. Both native libraries are release
builds. The APK permits `adb run-as` for private per-window files.

```sh
uv run --locked python -m container_benchmark.android_matrix --build \
  --source "vole=$CORE" --output .work/matrix-build --version "$VERSION_CODE"
uv run --locked python -m container_benchmark.android_matrix --install \
  --app-build .work/matrix-build/build.json --serial "$SERIAL"
uv run --locked python -m container_benchmark.android_matrix \
  --source "vole=$CORE" --output .work/android-direct-js --profile direct --mode js \
  --app-build .work/matrix-build/build.json --serial "$SERIAL" \
  --lan "$MAC_WIRED_IPV4" --phone "$ANDROID_WIRED_IPV4" --image "$IMAGE" \
  --origin-build "$ORIGIN_BUILD" --geodata "$GEODATA" --revision "$REVISION" \
  --kernel-manifest "$KERNEL_MANIFEST" --linux-reference-build "$REFERENCE_BUILD"
```

Use a fresh output directory each time. Reuse the existing signing identity via
`MATRIX_STORE`, `MATRIX_STORE_PASSWORD`, `MATRIX_ALIAS` and `MATRIX_KEY_PASSWORD`
when the installed APK uses a custom key. Otherwise Gradle uses its debug key.
Installation is explicit and preserves the package and VPN authorization. For a
proxy window supply `--peer-artifacts` and use `--preflight-only` first. A missing
native hop receipt cannot certify Hysteria 2 port hopping.
