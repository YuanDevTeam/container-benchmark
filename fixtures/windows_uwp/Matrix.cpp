#include <windows.h>
#include <winrt/Windows.Data.Json.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include "vole_windows_uwp.h"

using winrt::Windows::Data::Json::JsonObject;

static bool allowed(const JsonObject& request) {
    const auto payload = request.GetNamedObject(L"payload");
    if (request.GetNamedNumber(L"bridgeVersion") != 3 ||
        payload.GetNamedString(L"profileName") != L"Vole Docker Benchmark") {
        return false;
    }
    const auto method = request.GetNamedString(L"method");
    if (method != L"startVpn") {
        return method == L"stopVpn" || method == L"getVpnStatus";
    }
    const auto policy = payload.GetNamedObject(L"policy");
    const auto capture = policy.GetNamedObject(L"testIpv4Egress");
    const auto hosts = capture.GetNamedArray(L"destinations");
    return !policy.GetNamedBoolean(L"alwaysOn") &&
           !policy.GetNamedBoolean(L"allowLocalNetwork") &&
           policy.GetNamedArray(L"excludedCidrs").Size() == 0 &&
           capture.GetNamedBoolean(L"captureOnlyDestinations") &&
           (hosts.Size() == 2 || hosts.Size() == 3) &&
           hosts.GetStringAt(0) == L"172.24.63.248" &&
           hosts.GetStringAt(1) == L"172.24.63.249" &&
           (hosts.Size() == 2 || hosts.GetStringAt(2) == L"172.24.63.250");
}

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc != 3 || std::wstring_view(argv[1]) != L"invoke") return 2;
        const std::filesystem::path file(argv[2]);
        if (!file.is_absolute() || file.extension() != L".json" ||
            !std::filesystem::is_regular_file(file)) return 2;
        const auto size = std::filesystem::file_size(file);
        if (size == 0 || size > (1U << 20)) return 2;
        std::string json(size, '\0');
        std::ifstream input(file, std::ios::binary);
        if (!input.read(json.data(), size) || json.find('\0') != std::string::npos) return 2;
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
        const auto request = JsonObject::Parse(winrt::to_hstring(json));
        if (!allowed(request)) return 2;
        // Forward the exact object which passed the scope check.
        const auto wire = winrt::to_string(request.Stringify());
        std::unique_ptr<char, decltype(&VoleFree)> reply(
            VoleWindowsVpnInvoke(wire.c_str()), VoleFree);
        if (!reply) return 1;
        std::cout << reply.get() << '\n';
        return 0;
    } catch (...) {
        std::cerr << "Vole Matrix request failed\n";
        return 2;
    }
}
