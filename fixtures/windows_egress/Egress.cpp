// The dynamic fixture accepts a single private lab address, never arbitrary
// profile settings. Keep it in its own package, separate from Matrix.cpp.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <iostream>
#include <memory>
#include <string>
#include "vole_windows_uwp.h"
#pragma comment(lib, "ws2_32.lib")

using namespace winrt::Windows::Data::Json;

static bool lab_address(const wchar_t* target) {
    IN_ADDR ip{};
    if (InetPtonW(AF_INET, target, &ip) != 1) return false;
    const auto& bytes = ip.S_un.S_un_b;
    return bytes.s_b1 == 10 ||
           (bytes.s_b1 == 172 && bytes.s_b2 >= 16 && bytes.s_b2 <= 31) ||
           (bytes.s_b1 == 192 && bytes.s_b2 == 168);
}

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc < 2) return 2;
        const std::wstring_view action(argv[1]);
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
        auto request = JsonObject::Parse(
#if BINDING_PROBE
            LR"({"bridgeVersion":3,"payload":{"profileName":"Vole Binding Probe"}})");
        if (action == L"start" && (argc != 3 || std::wstring_view(argv[2]) != L"10.253.0.5")) return 2;
#else
            LR"({"bridgeVersion":3,"payload":{"profileName":"Vole Egress Test"}})");
#endif
        if (action == L"start" && argc == 3 && lab_address(argv[2])) {
            const auto config = JsonObject::Parse(LR"({
                "ipv6":false,"mode":"rule","mixed-port":0,
                "dns":{"enable":false},
                "tun":{"enable":true,"mtu":1400,"auto-route":true,
                       "auto-detect-interface":true},
                "rules":["MATCH,DIRECT"]
            })");
            JsonArray capture;
            capture.Append(JsonValue::CreateStringValue(std::wstring(argv[2]) + L"/32"));
            config.GetNamedObject(L"tun").SetNamedValue(L"route-address", capture);
            auto payload = request.GetNamedObject(L"payload");
            payload.SetNamedValue(L"configYaml", JsonValue::CreateStringValue(config.Stringify()));
            payload.SetNamedValue(L"networkSettings", JsonObject::Parse(
                LR"({"ipv4Address":"198.18.0.2","dnsIpv4Address":"198.18.0.1",
                     "ipv6Address":"fd00::2","dnsIpv6Address":"fd00::1"})"));
            payload.SetNamedValue(L"policy", JsonObject::Parse(
                LR"({"alwaysOn":false,"allowLocalNetwork":true,"excludedCidrs":[]})"));
            request.SetNamedValue(L"method", JsonValue::CreateStringValue(L"startVpn"));
        } else if (argc == 2 && (action == L"status" || action == L"stop")) {
            request.SetNamedValue(L"method", JsonValue::CreateStringValue(
                action == L"stop" ? L"stopVpn" : L"getVpnStatus"));
        } else {
            return 2;
        }
        const auto wire = winrt::to_string(request.Stringify());
        std::unique_ptr<char, decltype(&VoleFree)> reply(
            VoleWindowsVpnInvoke(wire.c_str()), VoleFree);
        if (!reply) return 1;
        std::cout << reply.get() << '\n';
        return JsonObject::Parse(winrt::to_hstring(reply.get())).GetNamedBoolean(L"success") ? 0 : 1;
    } catch (...) {
        std::cerr << "Vole Egress request failed\n";
        return 2;
    }
}
