# macOS benchmark NE host

The test-only App embeds a Packet Tunnel App Extension. It uses the same macOS
bundle identifiers, team and automatic signing as the current Apple project.
The Provider calls the compiled Vole Core in its own process and borrows the
utun created by Network Extension.

Build against the ordinary release of an explicit Core checkout:

```sh
xcodebuild -project VoleMacNETest.xcodeproj -scheme VoleMacNETest \
  -configuration Release -derivedDataPath "$OWNED_BUILD" ARCHS=arm64 \
  VOLE_CORE_INCLUDE="$CORE/include" VOLE_CORE_LIB="$CORE_MACOS_RELEASE_LIB" \
  -allowProvisioningUpdates build
```

For an offline compile and link check, omit `-allowProvisioningUpdates` and use
`CODE_SIGNING_ALLOWED=NO`. The result embeds
`Contents/PlugIns/VoleMacNEProvider.appex`. Before starting a VPN, the runner
must verify that the registered Provider resolves uniquely to that fixture.
A product App or Provider with the same identifiers requires resolving the
registration conflict before any benchmark session starts.

Invoke `VoleMacNETest.app/Contents/MacOS/VoleMacNETest`. Each successful command
writes one JSON object on stdout.

- `container` discovers the entitled shared group path and its private
  benchmark subtree `windowRoot`.
- `stage` reads a JSON envelope from stdin, stages the owned window, and returns
  `launchFile`, `receiptFile` and `windowPath`.
- `start <launch.json>` installs or updates the exact owned VPN configuration
  and returns the Provider's bundle path, PID, start time and verified utun
  settings.
- `status` returns the owned live receipt.
- `phase active` and `phase drain` mark the measured phases.
- `stop` waits until the VPN is disconnected and returns the joined Provider's
  private final receipt.
- `discard <launch.json>` removes the exact staged window after verifying its
  ownership and checking that the test VPN configuration is inactive.
- `remove` removes the exact inactive test VPN configuration.

The staging envelope contains `runID`, `coreConfig`, `geoIPBase64`,
`geoSiteBase64`, `includedIPv4`, `physicalInterface`, `fixtureClientIPv4` and
`fixtureDnsIPv4`. PROXY windows also supply `proxyEndpointIPv4` and
`proxyEndpointPorts` for the owned proxy endpoint. The endpoint stays outside the
captured origin and synthetic DNS routes. The Provider verifies the single
owned proxy node and its protocol-specific fields, the CN/OTHER split, and the
DIRECT DNS relay on the selected physical interface. XHTTP download inherits
the same owned endpoint. Realm control and STUN, and optional MASQUE node DNS,
use the frozen ports on the selected peer. Startup status reports the accepted
peer scope. Optional `tunnelRemoteIPv4` selects a noncaptured lab peer.
Optional `maxSessionSeconds` bounds the Provider session. The App writes a
fresh 0700 window directory under its entitled `windowRoot`, decodes each
GeoData file exactly and sets the Core `dataDir` to the staged `inputs` folder.
The runner communicates with the App over inherited stdin and stdout.

The runner owns the before/during/after isolation checks. The Provider declares
only the supplied owned IPv4 host routes and binds Core's upstream sockets to
the verified physical interface. The tests use private CA trust and explicit
DNS. The fixture owns only its benchmark subtree and its own marked VPN
configuration.
