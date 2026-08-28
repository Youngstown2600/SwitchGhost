#include "switchghost/Baseline.h"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <stdexcept>

namespace switchghost {
namespace {
std::string clean(std::string s){for(char&c:s)if(c=='\r'||c=='\n'||c=='\t')c=' ';return s;}
std::string digestTls(const std::string&s){if(s.empty())return"none";std::string l=s;std::transform(l.begin(),l.end(),l.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});if(l.find("tlsv1.3")!=std::string::npos)return"TLS1.3";if(l.find("tlsv1.2")!=std::string::npos)return"TLS1.2";if(l.find("tlsv1.1")!=std::string::npos)return"TLS1.1";if(l.find("tlsv1")!=std::string::npos)return"TLS1.0";if(l.find("unavailable")!=std::string::npos||l.find("not confirmed")!=std::string::npos)return"unavailable";return"present";}
std::string val(const std::string&line){auto p=line.find('=');return p==std::string::npos?std::string{}:line.substr(p+1);}
}

BaselineSnapshot BaselineStore::fromAudit(const AuditResult&r){BaselineSnapshot b;b.target=r.options.host+":"+std::to_string(r.options.port);b.transport=PbxAudit::transportName(r.options.transport);b.product=r.fingerprint.product;b.vendor=r.fingerprint.vendor;b.version=r.fingerprint.version;b.serverBanner=r.fingerprint.serverBanner;b.tlsDigest=digestTls(r.tlsSummary);b.highCount=r.highCount;b.warnCount=r.warnCount;b.passCount=r.passCount;b.infoCount=r.infoCount;std::set<std::string>s;for(const auto&x:r.responses)for(const auto&f:x.findings)s.insert(f.severity+"|"+f.title);for(const auto&f:r.postureFindings)s.insert(f.severity+"|"+f.title);b.findingKeys.assign(s.begin(),s.end());return b;}

std::string BaselineSnapshot::toText()const{std::ostringstream o;o<<"SWITCHGHOST_BASELINE=2\n"<<"target="<<clean(target)<<"\ntransport="<<clean(transport)<<"\nproduct="<<clean(product)<<"\nvendor="<<clean(vendor)<<"\nversion="<<clean(version)<<"\nserver="<<clean(serverBanner)<<"\ntls="<<clean(tlsDigest)<<"\nhigh="<<highCount<<"\nwarn="<<warnCount<<"\npass="<<passCount<<"\ninfo="<<infoCount<<"\n";for(const auto&f:findingKeys)o<<"finding="<<clean(f)<<"\n";return o.str();}

void BaselineStore::save(const std::string&path,const BaselineSnapshot&b){if(path.empty())throw std::runtime_error("baseline path is required");std::filesystem::path p(path);if(p.has_parent_path()){std::error_code ec;std::filesystem::create_directories(p.parent_path(),ec);}std::ofstream out(path,std::ios::trunc);if(!out)throw std::runtime_error("unable to write baseline: "+path);out<<b.toText();}

BaselineSnapshot BaselineStore::load(const std::string&path){std::ifstream in(path);if(!in)throw std::runtime_error("unable to open baseline: "+path);BaselineSnapshot b;std::string line;bool magic=false;while(std::getline(in,line)){if(line=="SWITCHGHOST_BASELINE=2"){magic=true;continue;}if(line.rfind("target=",0)==0)b.target=val(line);else if(line.rfind("transport=",0)==0)b.transport=val(line);else if(line.rfind("product=",0)==0)b.product=val(line);else if(line.rfind("vendor=",0)==0)b.vendor=val(line);else if(line.rfind("version=",0)==0)b.version=val(line);else if(line.rfind("server=",0)==0)b.serverBanner=val(line);else if(line.rfind("tls=",0)==0)b.tlsDigest=val(line);else if(line.rfind("high=",0)==0)b.highCount=static_cast<unsigned>(std::stoul(val(line)));else if(line.rfind("warn=",0)==0)b.warnCount=static_cast<unsigned>(std::stoul(val(line)));else if(line.rfind("pass=",0)==0)b.passCount=static_cast<unsigned>(std::stoul(val(line)));else if(line.rfind("info=",0)==0)b.infoCount=static_cast<unsigned>(std::stoul(val(line)));else if(line.rfind("finding=",0)==0)b.findingKeys.push_back(val(line));}if(!magic)throw std::runtime_error("not a SwitchGhost 0.2 baseline file: "+path);return b;}

BaselineDiff BaselineStore::diff(const BaselineSnapshot&a,const BaselineSnapshot&b){BaselineDiff d;auto changed=[&](const std::string&label,const std::string&x,const std::string&y){if(x!=y){d.changed=true;d.changes.push_back(label+": "+(x.empty()?"<none>":x)+" -> "+(y.empty()?"<none>":y));}};changed("Target",a.target,b.target);changed("Transport",a.transport,b.transport);changed("Product",a.product,b.product);changed("Vendor",a.vendor,b.vendor);changed("Version",a.version,b.version);changed("Server banner",a.serverBanner,b.serverBanner);changed("TLS posture",a.tlsDigest,b.tlsDigest);auto counts=[&](const std::string&name,unsigned x,unsigned y){if(x!=y){d.changed=true;d.changes.push_back(name+": "+std::to_string(x)+" -> "+std::to_string(y));}};counts("HIGH",a.highCount,b.highCount);counts("WARN",a.warnCount,b.warnCount);counts("PASS",a.passCount,b.passCount);counts("INFO",a.infoCount,b.infoCount);std::set<std::string>sa(a.findingKeys.begin(),a.findingKeys.end()),sb(b.findingKeys.begin(),b.findingKeys.end());for(const auto&x:sb)if(!sa.count(x)){d.changed=true;d.newFindings.push_back(x);}for(const auto&x:sa)if(!sb.count(x)){d.changed=true;d.resolvedFindings.push_back(x);}return d;}

std::string BaselineDiff::toText()const{std::ostringstream o;o<<"SWITCHGHOST // BASELINE DIFF\n---------------------------\n";if(!changed){o<<"NO MATERIAL CHANGE DETECTED\n";return o.str();}for(const auto&s:changes)o<<"CHANGE  "<<s<<"\n";if(!newFindings.empty()){o<<"\nNEW FINDINGS\n";for(const auto&s:newFindings)o<<" + "<<s<<"\n";}if(!resolvedFindings.empty()){o<<"\nRESOLVED / NO LONGER OBSERVED\n";for(const auto&s:resolvedFindings)o<<" - "<<s<<"\n";}return o.str();}

} // namespace switchghost
