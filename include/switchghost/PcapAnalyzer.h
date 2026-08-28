#pragma once
#include "switchghost/PbxAudit.h"
#include <cstddef>
#include <string>
#include <vector>

namespace switchghost {

struct PcapAuditReport {
    std::string path;
    std::size_t sipPackets{0};
    std::size_t sipRequests{0};
    std::size_t sipResponses{0};
    std::vector<std::string> methods;
    std::vector<std::string> endpoints;
    std::vector<std::string> banners;
    std::vector<AuditFinding> findings;
    std::string analyzerOutput;
    std::string toText() const;
};

class PcapAnalyzer {
public:
    static bool available();
    static PcapAuditReport analyze(const std::string& path,unsigned timeoutMs=20000);
};

} // namespace switchghost
