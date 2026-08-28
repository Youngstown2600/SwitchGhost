#pragma once
#include "switchghost/PbxAudit.h"
#include <cstdint>
#include <string>

namespace switchghost {

struct SipCredentials {
    std::string domain;
    std::string registrar;
    std::string username;
    std::string password;
    std::string authId;
    std::string displayName;
    std::uint16_t port{5060};
    AuditTransport transport{AuditTransport::Udp};
};

struct RegistrationResult {
    bool registered{false};
    int statusCode{0};
    std::string reason;
    std::string realm;
    std::string algorithm;
    std::string server;
    double latencyMs{0.0};
    std::string detail;
};

class SipRegistrar {
public:
    static RegistrationResult registerAccount(const SipCredentials& credentials,unsigned timeoutMs=2500);
    static RegistrationResult unregisterAccount(const SipCredentials& credentials,unsigned timeoutMs=2500);
};

} // namespace switchghost
