#pragma once
#include "switchghost/AuditPipeline.h"
#include <string>
#include <vector>

namespace switchghost {

struct BaselineSnapshot {
    std::string target;
    std::string transport;
    std::string product;
    std::string vendor;
    std::string version;
    std::string serverBanner;
    std::string tlsDigest;
    unsigned highCount{0};
    unsigned warnCount{0};
    unsigned passCount{0};
    unsigned infoCount{0};
    std::vector<std::string> findingKeys;
    std::string toText() const;
};

struct BaselineDiff {
    bool changed{false};
    std::vector<std::string> changes;
    std::vector<std::string> newFindings;
    std::vector<std::string> resolvedFindings;
    std::string toText() const;
};

class BaselineStore {
public:
    static BaselineSnapshot fromAudit(const AuditResult& result);
    static void save(const std::string& path,const BaselineSnapshot& snapshot);
    static BaselineSnapshot load(const std::string& path);
    static BaselineDiff diff(const BaselineSnapshot& before,const BaselineSnapshot& after);
};

} // namespace switchghost
