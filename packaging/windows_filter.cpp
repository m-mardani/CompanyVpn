// Session-scoped outbound filters. BFE removes this sublayer even on helper exit.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <initializer_list>
#include <vector>
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "rpcrt4.lib")

namespace {
HANDLE engine = nullptr;
GUID sublayer;
wchar_t title[] = L"Company Connect device VPN";

void check(DWORD result) {
    if (result != ERROR_SUCCESS) throw result;
}

FWPM_FILTER_CONDITION0 condition(GUID field, FWP_DATA_TYPE type, UINT32 value) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey = field;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = type;
    if (type == FWP_UINT8) c.conditionValue.uint8 = static_cast<UINT8>(value);
    if (type == FWP_UINT16) c.conditionValue.uint16 = static_cast<UINT16>(value);
    if (type == FWP_UINT32) c.conditionValue.uint32 = value;
    return c;
}

void filter(GUID layer, std::initializer_list<FWPM_FILTER_CONDITION0> rules) {
    std::vector<FWPM_FILTER_CONDITION0> fields(rules);
    FWPM_FILTER0 f{};
    f.layerKey = layer;
    f.subLayerKey = sublayer;
    f.displayData.name = title;
    f.action.type = fields.empty() ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = fields.empty() ? 0 : 12;
    f.numFilterConditions = static_cast<UINT32>(fields.size());
    f.filterCondition = fields.data();
    check(FwpmFilterAdd0(engine, &f, nullptr, nullptr));
}
}

extern "C" __declspec(dllexport) void WINAPI release() {
    if (engine) FwpmEngineClose0(engine);
    engine = nullptr;
}

extern "C" __declspec(dllexport) DWORD WINAPI protect(UINT32 index, const wchar_t* peer, UINT16 port) {
    try {
        FWPM_SESSION0 session{};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData.name = title;
        check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine));
        check(FwpmTransactionBegin0(engine, 0));
        FWPM_SUBLAYER0 layer{};
        auto r = UuidCreate(&sublayer);
        if (r != RPC_S_OK && r != RPC_S_UUID_LOCAL_ONLY) throw static_cast<DWORD>(r);
        layer.subLayerKey = sublayer;
        layer.displayData.name = title;
        layer.weight = 0x7000;
        check(FwpmSubLayerAdd0(engine, &layer, nullptr));
        const auto tcp = condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_TCP);
        const auto udp = condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_UDP);
        const auto ssh = condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, port);
        auto loop = condition(FWPM_CONDITION_FLAGS, FWP_UINT32, FWP_CONDITION_FLAG_IS_LOOPBACK);
        loop.matchType = FWP_MATCH_FLAGS_ALL_SET;
        for (bool ipv6 : {false, true}) {
            GUID target = ipv6 ? FWPM_LAYER_OUTBOUND_TRANSPORT_V6 : FWPM_LAYER_OUTBOUND_TRANSPORT_V4;
            filter(target, {loop});
            filter(target, {condition(FWPM_CONDITION_INTERFACE_INDEX, FWP_UINT32, index)});
            filter(target, {udp, condition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, ipv6 ? 546 : 68),
                            condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, ipv6 ? 547 : 67)});
            if (ipv6) {
                for (UINT16 type : {133, 135, 136})
                    filter(target, {condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_ICMPV6),
                                    condition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, type)});
                FWP_BYTE_ARRAY16 addr{};
                if (InetPtonW(AF_INET6, peer, &addr) == 1) {
                    auto address = condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_BYTE_ARRAY16_TYPE, 0);
                    address.conditionValue.byteArray16 = &addr;
                    filter(target, {tcp, address, ssh});
                }
            } else {
                IN_ADDR addr{};
                if (InetPtonW(AF_INET, peer, &addr) == 1)
                    filter(target, {tcp, condition(FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                                  FWP_UINT32, ntohl(addr.S_un.S_addr)), ssh});
            }
            filter(target, {});
        }
        check(FwpmTransactionCommit0(engine));
        return ERROR_SUCCESS;
    } catch (DWORD error) {
        release();
        return error;
    } catch (...) {
        release();
        return ERROR_GEN_FAILURE;
    }
}
