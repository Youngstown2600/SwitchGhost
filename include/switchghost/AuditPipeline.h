#pragma once
#include "switchghost/PbxAudit.h"
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace switchghost {

enum class AuditProfile { Standard, Deep };

struct FingerprintEvidence {
    std::string source;
    std::string signal;
    int weight{0};
};

struct Fingerprint {
    std::string host;
    std::string vendor;
    std::string product;
    std::string version;
    std::string family;
    std::string confidence;
    int score{0};
    std::string serverBanner;
    std::string userAgentBanner;
    std::string authRealm;
    std::vector<std::string> capabilities;
    std::vector<FingerprintEvidence> evidence;
    std::string toText() const;
};

struct ApplicabilityEntry {
    std::string source;
    std::string id;
    std::string title;
    std::string verdict;       // MATCHED / LIKELY / NOT APPLICABLE / UNKNOWN
    std::string confidence;
    std::vector<std::string> evidence;
};

struct ApplicabilityReport {
    std::string target;
    std::vector<ApplicabilityEntry> entries;
    std::string toText() const;
};

struct AuditOptions {
    std::string host;
    std::string usernameHint;
    std::uint16_t port{5060};
    std::uint16_t tlsPort{5061};
    AuditTransport transport{AuditTransport::Udp};
    AuditProfile profile{AuditProfile::Standard};
    unsigned timeoutMs{1500};
    bool includeParserAudit{false};
    bool includeResilienceAudit{false};
    bool includeTlsAudit{true};
    bool includeVulnerabilityLookup{true};
    bool includeRewriteAudit{true};
    bool includeTopologyAnalysis{true};
    bool includeAuthHardeningAnalysis{true};
    bool includeExtensionAudit{false};
    unsigned extensionFirst{100};
    unsigned extensionLast{120};
};

struct AuditResult {
    AuditOptions options;
    Fingerprint fingerprint;
    std::vector<AuditResponse> responses;
    std::vector<ExtensionAuditEntry> extensions;
    std::string tlsSummary;
    std::string vulnerabilitySummary;
    std::string applicabilitySummary;
    std::vector<AuditFinding> postureFindings;
    unsigned highCount{0};
    unsigned warnCount{0};
    unsigned passCount{0};
    unsigned infoCount{0};
    std::string toText() const;
};

using ProgressCallback = std::function<void(unsigned,unsigned,const std::string&)>;

class AuditPipeline {
public:
    static std::string profileName(AuditProfile profile);
    static AuditProfile profileFromString(const std::string& text);
    static AuditOptions profileDefaults(AuditProfile profile);
    static Fingerprint fingerprintFromProbe(const AuditResponse& probe);
    static Fingerprint fingerprintFromResponses(const std::vector<AuditResponse>& responses,const std::string& auxiliaryEvidence={});
    static Fingerprint fingerprintTarget(const std::string& host,std::uint16_t port=5060,AuditTransport transport=AuditTransport::Udp,unsigned timeoutMs=1500);
    static std::string vulnerabilityLookup(const Fingerprint& fp,unsigned maxResults=10);
    static ApplicabilityReport validateApplicability(const Fingerprint& fp,const std::string& vulnerabilityIntel,const std::vector<AuditResponse>& responses={});
    static AuditResult run(const AuditOptions& options,const ProgressCallback& progress={});
};

} // namespace switchghost
