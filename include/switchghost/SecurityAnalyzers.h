#pragma once
#include "switchghost/PbxAudit.h"
#include <cstdint>
#include <string>
#include <vector>

namespace switchghost {

struct AnalyzerReport {
    std::string title;
    std::vector<AuditFinding> findings;
    std::string notes;
    std::string toText() const;
};

class TopologyInspector {
public:
    static AnalyzerReport analyzeResponses(const std::vector<AuditResponse>& responses);
    static AnalyzerReport analyzeText(const std::string& text,const std::string& sourceLabel="capture");
};

class AuthInspector {
public:
    static AnalyzerReport analyze(const std::vector<AuditResponse>& responses);
};

struct TlsPosture {
    std::string host;
    std::uint16_t port{5061};
    std::string handshake;
    std::string certificate;
    std::vector<AuditFinding> findings;
    std::string toText() const;
};

class TlsInspector {
public:
    static TlsPosture inspect(const std::string& host,std::uint16_t port=5061,unsigned timeoutMs=5000);
};

} // namespace switchghost
