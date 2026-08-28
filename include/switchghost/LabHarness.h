#pragma once
#include "switchghost/AuditPipeline.h"
#include "switchghost/Baseline.h"
#include "switchghost/ExploitEngine.h"
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace switchghost {

struct LabHealth {
    bool reachable{false};
    int statusCode{0};
    double latencyMs{0.0};
    std::string banner;
    std::string detail;
    std::string toText() const;
};

struct LabPhaseResult {
    std::string id;
    std::string title;
    std::string verdict; // COMPLETED / ABORTED / INCONCLUSIVE
    LabHealth healthAfter;
    std::vector<AuditResponse> responses;
    std::vector<std::string> notes;
};

struct LabOptions {
    std::string host;
    std::uint16_t port{5060};
    std::uint16_t tlsPort{5061};
    AuditTransport transport{AuditTransport::Udp};
    unsigned timeoutMs{1200};
    std::string usernameHint;
    std::string requestedPublicId; // optional CVE-* or EDB-* focus
    bool operatorConfirmed{false};
    bool includePublicIntel{true};
    bool includeDigest{true};
    bool includeParser{true};
    bool includeStateMachine{true};
    bool includeRegistrar{true};
    bool includeRewrite{true};
    bool capturePcap{false};
    std::string evidenceDir;
    std::vector<std::string> exactAllowTargets;
};

struct LabReport {
    std::string sessionId;
    LabOptions options;
    std::string policyDecision;
    LabHealth before;
    LabHealth after;
    Fingerprint fingerprint;
    std::string vulnerabilityIntel;
    ApplicabilityReport applicability;
    std::string candidateApplicability;
    std::vector<std::string> candidateValidators;
    AssaultReport correlation;
    std::vector<LabPhaseResult> phases;
    BaselineSnapshot baselineBefore;
    BaselineSnapshot baselineAfter;
    BaselineDiff baselineDiff;
    bool healthFuseTripped{false};
    std::string evidencePath;
    std::string pcapPath;
    std::vector<std::string> warnings;
    std::string toText() const;
};

using LabProgressCallback=std::function<void(unsigned,unsigned,const std::string&)>;

class LabHarness {
public:
    // CTF/Lab mode intentionally refuses public-routable targets. exactAllowTargets
    // narrows scope further; it never overrides the private/loopback requirement.
    static bool targetAllowed(const std::string& host,bool operatorConfirmed,
                              const std::vector<std::string>& exactAllowTargets,
                              std::string* reason=nullptr);
    static LabHealth healthCheck(const std::string& host,std::uint16_t port=5060,
                                 AuditTransport transport=AuditTransport::Udp,
                                 unsigned timeoutMs=900);
    static LabReport run(const LabOptions& options,const LabProgressCallback& progress={});
};

} // namespace switchghost
