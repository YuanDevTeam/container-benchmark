# Android HTTP JS test host

Use an explicit Vole source checkout, Gradle 9.9.2 or later, Android SDK
platform 37.2, and an emulator at Android API 26 or later. The Core build
uses QuickJS-NG in the test app process. The host uses
a package-specific VpnService with a route for the emulator host alias
`10.0.2.2`, allowing only the test package into the tunnel. Startup logs
the actual ABI and guest page size; use a 16 KiB image for that coverage.

Build the origin for the architecture of the [isolated server container](../../docs/server-containers.md).

```sh
mkdir -p .work
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath \
  -o .work/http-js-origin fixtures/android_http_js/origin.go
```

Use `GOARCH=amd64` for an x86-64 container. Run `http-js-origin cert.pem key.pem`
inside the test-owned container. Use a certificate for `js-rewrite.test` signed
by the fixture CA. Forward ports 18080 (HTTP/1.1), 18443 (TLS HTTP/1.1), and
18444 (TLS HTTP/2) to emulator host loopback. On POST `/rewrite`, the
origin verifies `x-vole-native: ready`, `x-vole-request: js` and body
`probe:js`. A successful origin response contains body `origin:probe:js`
and an `X-Origin-Protocol` header recording the origin connection's HTTP
version as `HTTP/1.1` or `HTTP/2.0`.

From the benchmark checkout, build and install the test APK using the
Android artifacts for the guest ABI. Gradle reads the same plugin YAML as
Vole's offline tests.

```sh
vole=/absolute/path/to/Vole
VOLE_ANDROID_TARGETS=aarch64-linux-android \
  uv run --project "$vole/scripts" --locked vole-scripts build android
gradle -p fixtures/android_http_js -PvoleSource="$vole" installDebug
```

Set `-PvoleJniLibs=/absolute/path/to/android` when the native build uses a
custom output directory. Set `ANDROID_SERIAL` for the selected emulator.
Copy only the temporary test CA and its private key to the debug app's
private data directory, then start its launcher activity:

```sh
probe=io.github.yuandevteam.vole.jsprobe
adb shell -T "run-as $probe sh -c 'mkdir -p files; umask 077; cat > files/ca.pem'" < ca.pem
adb shell -T "run-as $probe sh -c 'umask 077; cat > files/mitm-key.pem'" < mitm-key.pem
adb shell am start -n "$probe/.ProbeActivity"
adb logcat -s VoleJsProbe
```

Approve the emulator's VPN prompt on the first run. The host exercises
`testHttp` before startup, verifies HTTP/H1, HTTPS/H1 and HTTPS/H2 over the
raw-IP TUN, and confirms reconnect and stop. Test code checks both TLS legs'
negotiated protocols and the final body. A separate offline sample checks a
256 KiB binary round trip. The terminal result is `PASS Android HTTP JS`
or `FAIL Android HTTP JS`. Uninstall the debug package to remove its private
fixture material.
