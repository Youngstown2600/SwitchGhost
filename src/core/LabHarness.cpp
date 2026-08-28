#include "switchghost/LabHarness.h"
#include "switchghost/PbxAudit.h"
#include <algorithm>
#include <chrono>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace switchghost {
namespace {

std::string lower(std::string s){for(char&c:s)c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));return s;}
std::string sessionId(){std::mt19937_64 r{std::random_device{}()};std::ostringstream o;o<<std::hex<<std::setw(12)<<std::setfill('0')<<(r()&0xffffffffffffULL);return o.str();}

bool privateV4(std::uint32_t be){const auto x=ntohl(be);const unsigned a=(x>>24)&0xff,b=(x>>16)&0xff;if(a==10||a==127)return true;if(a==172&&b>=16&&b<=31)return true;if(a==192&&b==168)return true;if(a==169&&b==254)return true;return false;}

#ifndef _WIN32
bool privateSockaddr(const sockaddr*sa){
    if(!sa)return false;
    if(sa->sa_family==AF_INET){return privateV4(reinterpret_cast<const sockaddr_in*>(sa)->sin_addr.s_addr);}
    if(sa->sa_family==AF_INET6){const auto*b=reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr.s6_addr;if(IN6_IS_ADDR_LOOPBACK(&reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr)||IN6_IS_ADDR_LINKLOCAL(&reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr))return true;return (b[0]&0xfe)==0xfc;}
    return false;
}

bool resolvePrivateOnly(const std::string&host,std::vector<std::string>*resolved=nullptr){
    addrinfo hints{};hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_DGRAM;addrinfo*res=nullptr;if(getaddrinfo(host.c_str(),nullptr,&hints,&res)!=0||!res)return false;bool any=false,all=true;for(auto*p=res;p;p=p->ai_next){if(p->ai_family!=AF_INET&&p->ai_family!=AF_INET6)continue;any=true;if(!privateSockaddr(p->ai_addr))all=false;if(resolved){char buf[INET6_ADDRSTRLEN]{};const void*src=p->ai_family==AF_INET?static_cast<const void*>(&reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr):static_cast<const void*>(&reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr);if(inet_ntop(p->ai_family,src,buf,sizeof(buf)))resolved->push_back(buf);}}freeaddrinfo(res);return any&&all;
}
#else
bool resolvePrivateOnly(const std::string&host,std::vector<std::string>*resolved=nullptr){(void)host;(void)resolved;return false;}
#endif

bool exactAllowed(const std::string&host,const std::vector<std::string>&allow,const std::vector<std::string>&resolved){if(allow.empty())return true;const auto lh=lower(host);for(const auto&a:allow){const auto la=lower(a);if(la==lh)return true;for(const auto&r:resolved)if(la==lower(r))return true;}return false;}

void writeText(const std::filesystem::path&p,const std::string&s){std::error_code ec;std::filesystem::create_directories(p.parent_path(),ec);std::ofstream out(p,std::ios::trunc);if(out)out<<s;}

std::string responsesText(const std::vector<AuditResponse>&rs){std::ostringstream o;for(const auto&r:rs)o<<r.toText(true)<<"\n";return o.str();}

class PcapGuard {
public:
    bool start(const LabOptions&o,const std::filesystem::path&path,std::string&note){
#ifndef _WIN32
        const char*tool="tcpdump";pid_=fork();if(pid_<0){note="tcpdump capture could not fork";return false;}if(pid_==0){
            const auto port=std::to_string(o.port),tls=std::to_string(o.tlsPort);const std::string p=path.string();
            execlp(tool,tool,"-i","any","-U","-n","-w",p.c_str(),"host",o.host.c_str(),"and","(","port",port.c_str(),"or","port",tls.c_str(),")",static_cast<char*>(nullptr));_exit(127);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(180));int st=0;const auto w=waitpid(pid_,&st,WNOHANG);if(w==pid_){pid_=-1;note="tcpdump unavailable or capture permission denied; validation continued without PCAP";return false;}active_=true;note="tcpdump evidence capture armed";return true;
#else
        (void)o;(void)path;note="PCAP capture is not implemented for this platform";return false;
#endif
    }
    void stop(){
#ifndef _WIN32
        if(active_&&pid_>0){kill(pid_,SIGINT);int st=0;waitpid(pid_,&st,0);}active_=false;pid_=-1;
#endif
    }
    ~PcapGuard(){stop();}
private:
#ifndef _WIN32
    pid_t pid_{-1};
#endif
    bool active_{false};
};

AuditResult preAudit(const LabOptions&o){AuditOptions a=AuditPipeline::profileDefaults(AuditProfile::Standard);a.host=o.host;a.port=o.port;a.tlsPort=o.tlsPort;a.transport=o.transport;a.timeoutMs=o.timeoutMs;a.usernameHint=o.usernameHint;a.includeVulnerabilityLookup=false;a.includeParserAudit=false;a.includeResilienceAudit=false;a.includeExtensionAudit=false;a.includeTlsAudit=false;a.includeRewriteAudit=false;return AuditPipeline::run(a);}

AuditResult postSnapshot(const LabOptions&o,const AuditResult&before,const LabHealth&h){AuditResult a;a.options=before.options;a.fingerprint=before.fingerprint;AuditResponse r;r.target=o.host;r.port=o.port;r.transport=o.transport;r.testName="Post-validation health snapshot";r.statusCode=h.statusCode;r.latencyMs=h.latencyMs;r.server=h.banner;if(h.reachable)r.findings.push_back({"PASS","Post-validation SIP service reachable",h.detail});else r.findings.push_back({"HIGH","Post-validation SIP service unavailable",h.detail});a.responses.push_back(r);if(h.reachable)a.passCount=1;else a.highCount=1;return a;}

void filterApplicability(ApplicabilityReport&ap,const std::string&id){if(id.empty())return;const auto n=lower(id);std::vector<ApplicabilityEntry> keep;for(auto&e:ap.entries)if(lower(e.id)==n)keep.push_back(e);ap.entries=std::move(keep);}

std::vector<std::string> candidateValidatorsFor(const std::string&title){
    const auto t=lower(title);std::vector<std::string> v;auto add=[&](const std::string&x){if(std::find(v.begin(),v.end(),x)==v.end())v.push_back(x);};
    if(t.find("auth")!=std::string::npos||t.find("digest")!=std::string::npos||t.find("credential")!=std::string::npos||t.find("account")!=std::string::npos)add("LAB-DIGEST");
    if(t.find("register")!=std::string::npos||t.find("registrar")!=std::string::npos||t.find("contact")!=std::string::npos)add("LAB-REG");
    if(t.find("parser")!=std::string::npos||t.find("malformed")!=std::string::npos||t.find("sip")!=std::string::npos||t.find("request")!=std::string::npos)add("LAB-PARSER");
    if(t.find("dialog")!=std::string::npos||t.find("transaction")!=std::string::npos||t.find("bye")!=std::string::npos||t.find("cancel")!=std::string::npos||t.find("notify")!=std::string::npos)add("LAB-STATE");
    if(t.find("topology")!=std::string::npos||t.find("via")!=std::string::npos||t.find("contact")!=std::string::npos||t.find("alg")!=std::string::npos||t.find("nat")!=std::string::npos)add("LAB-EDGE");
    return v;
}

} // namespace

std::string LabHealth::toText()const{std::ostringstream o;o<<(reachable?"REACHABLE":"UNREACHABLE")<<" // SIP "<<statusCode<<" // "<<std::fixed<<std::setprecision(1)<<latencyMs<<" ms";if(!banner.empty())o<<" // "<<banner;if(!detail.empty())o<<" // "<<detail;return o.str();}

bool LabHarness::targetAllowed(const std::string&host,bool confirmed,const std::vector<std::string>&allow,std::string*reason){
    if(!confirmed){if(reason)*reason="operator confirmation is required (--lab-confirm or GUI checkbox)";return false;}
    if(host.empty()){if(reason)*reason="target is empty";return false;}
    std::vector<std::string> resolved;if(!resolvePrivateOnly(host,&resolved)){if(reason)*reason="CTF LAB HARNESS refuses public-routable/unresolved targets; use a private, loopback, link-local or IPv6 ULA lab address";return false;}
    if(!exactAllowed(host,allow,resolved)){if(reason)*reason="target is private but is not present in the optional exact allowlist";return false;}
    if(reason){std::ostringstream o;o<<"lab target accepted // private-only resolution";if(!allow.empty())o<<" // exact allowlist matched";*reason=o.str();}return true;
}

LabHealth LabHarness::healthCheck(const std::string&host,std::uint16_t port,AuditTransport transport,unsigned timeoutMs){LabHealth h;try{auto r=PbxAudit::serviceProbe(host,port,transport,timeoutMs);h.statusCode=r.statusCode;h.latencyMs=r.latencyMs;h.banner=!r.server.empty()?r.server:r.userAgent;h.reachable=r.statusCode!=0||!r.rawResponse.empty();h.detail=h.reachable?"SIP response observed":"no SIP response observed";}catch(const std::exception&e){h.detail=e.what();}return h;}

LabReport LabHarness::run(const LabOptions&o,const LabProgressCallback&progress){
    std::string policy;if(!targetAllowed(o.host,o.operatorConfirmed,o.exactAllowTargets,&policy))throw std::runtime_error("lab policy rejected target: "+policy);
    LabReport r;r.options=o;r.sessionId=sessionId();r.policyDecision=policy;
    const unsigned total=2u+(o.includeDigest?1u:0u)+(o.includeStateMachine?1u:0u)+(o.includeRegistrar?1u:0u)+(o.includeParser?1u:0u)+(o.includeRewrite?1u:0u)+(o.includePublicIntel?1u:0u);unsigned stepNo=0;auto step=[&](const std::string&s){++stepNo;if(progress)progress(stepNo,total,s);};

    std::filesystem::path evidenceRoot;if(!o.evidenceDir.empty()){evidenceRoot=std::filesystem::path(o.evidenceDir)/("switchghost-lab-"+r.sessionId);std::filesystem::create_directories(evidenceRoot);r.evidencePath=evidenceRoot.string();}

    step("Pre-validation SIP health and baseline");r.before=healthCheck(o.host,o.port,o.transport,o.timeoutMs);if(!r.before.reachable)throw std::runtime_error("lab target did not pass pre-validation SIP health check: "+r.before.detail);auto baseAudit=preAudit(o);r.fingerprint=baseAudit.fingerprint;r.baselineBefore=BaselineStore::fromAudit(baseAudit);

    PcapGuard pcap;if(o.capturePcap&&!evidenceRoot.empty()){std::string n;const auto path=evidenceRoot/"lab-session.pcap";if(pcap.start(o,path,n))r.pcapPath=path.string();else r.warnings.push_back(n);}else if(o.capturePcap&&evidenceRoot.empty())r.warnings.push_back("PCAP requested but no evidence directory was supplied; capture skipped");

    std::vector<AuditResponse> extra;
    auto runPhase=[&](const std::string&id,const std::string&title,auto fn){
        LabPhaseResult p;p.id=id;p.title=title;try{p.responses=fn();extra.insert(extra.end(),p.responses.begin(),p.responses.end());p.verdict="COMPLETED";}catch(const std::exception&e){p.verdict="INCONCLUSIVE";p.notes.push_back(e.what());}
        p.healthAfter=healthCheck(o.host,o.port,o.transport,std::min(o.timeoutMs,1000u));if(r.before.reachable&&!p.healthAfter.reachable){p.verdict="ABORTED";p.notes.push_back("HEALTH FUSE TRIPPED: target stopped answering after this phase; remaining validators were not run");r.healthFuseTripped=true;}r.phases.push_back(std::move(p));return !r.healthFuseTripped;
    };

    if(o.includeDigest){step("Digest/oracle lab validator");if(!runPhase("LAB-DIGEST","Digest challenge / account-oracle validator",[&]{return PbxAudit::digestOracleAudit(o.host,o.usernameHint.empty()?"switchghost-lab":o.usernameHint,o.port,o.transport,o.timeoutMs);}))goto done;}
    if(o.includeStateMachine){step("State-machine lab validator");if(!runPhase("LAB-STATE","Random no-dialog/no-subscription state canaries",[&]{return PbxAudit::stateMachineAudit(o.host,o.port,o.transport,o.timeoutMs);}))goto done;}
    if(o.includeRegistrar){step("Registrar lab validator");if(!runPhase("LAB-REG","Zero-expiry random-AOR registrar canaries",[&]{return PbxAudit::registrarCanaryAudit(o.host,o.port,o.transport,o.timeoutMs);}))goto done;}
    if(o.includeParser){step("Parser differential lab validator");if(!runPhase("LAB-PARSER","Bounded SIP parser differential corpus",[&]{return PbxAudit::parserAbuseAudit(o.host,o.port,o.transport,o.timeoutMs);}))goto done;}
    if(o.includeRewrite){step("SIP edge rewrite lab validator");if(!runPhase("LAB-EDGE","Via/Contact sentinel rewrite check",[&]{return std::vector<AuditResponse>{PbxAudit::rewriteAudit(o.host,o.port,o.transport,o.timeoutMs)};}))goto done;}

    if(o.includePublicIntel){step("Public vulnerability candidate correlation");r.vulnerabilityIntel=AuditPipeline::vulnerabilityLookup(r.fingerprint,20);r.applicability=AuditPipeline::validateApplicability(r.fingerprint,r.vulnerabilityIntel,baseAudit.responses);filterApplicability(r.applicability,o.requestedPublicId);if(!o.requestedPublicId.empty()){if(r.applicability.entries.empty())r.candidateApplicability="NO MATCH / UNKNOWN";else{r.candidateApplicability=r.applicability.entries.front().verdict;r.candidateValidators=candidateValidatorsFor(r.applicability.entries.front().title);}}}

done:
    pcap.stop();step("Post-validation health, drift and evidence seal");r.after=healthCheck(o.host,o.port,o.transport,o.timeoutMs);if(r.before.reachable&&!r.after.reachable)r.healthFuseTripped=true;auto afterAudit=postSnapshot(o,baseAudit,r.after);r.baselineAfter=BaselineStore::fromAudit(afterAudit);r.baselineDiff=BaselineStore::diff(r.baselineBefore,r.baselineAfter);r.correlation=ExploitEngine::correlate(baseAudit,extra);

    if(!evidenceRoot.empty()){
        writeText(evidenceRoot/"summary.txt",r.toText());writeText(evidenceRoot/"pre-health.txt",r.before.toText()+"\n");writeText(evidenceRoot/"post-health.txt",r.after.toText()+"\n");writeText(evidenceRoot/"fingerprint.txt",r.fingerprint.toText());writeText(evidenceRoot/"vulnerability-intel.txt",r.vulnerabilityIntel);writeText(evidenceRoot/"applicability.txt",r.applicability.toText());writeText(evidenceRoot/"correlation.txt",r.correlation.toText());writeText(evidenceRoot/"raw-probes.txt",responsesText(extra));BaselineStore::save((evidenceRoot/"baseline-before.sgb").string(),r.baselineBefore);BaselineStore::save((evidenceRoot/"baseline-after.sgb").string(),r.baselineAfter);writeText(evidenceRoot/"baseline-diff.txt",r.baselineDiff.toText());
    }
    return r;
}

std::string LabReport::toText()const{
    std::ostringstream o;o<<"SWITCHGHOST 0.6.0 // CTF LAB HARNESS\n"
      <<"===================================\n"
      <<"Session: "<<sessionId<<"\nTarget: "<<options.host<<":"<<options.port<<"/"<<PbxAudit::transportName(options.transport)<<"\nPolicy: "<<policyDecision<<"\n"
      <<"Safety boundary: private/loopback lab targets only; built-in non-destructive validators only; no public exploit payload execution.\n\n"
      <<"HEALTH BEFORE  "<<before.toText()<<"\nHEALTH AFTER   "<<after.toText()<<"\nHEALTH FUSE    "<<(healthFuseTripped?"TRIPPED — validation stopped/potential availability impact":"CLEAR")<<"\n";
    if(!evidencePath.empty())o<<"Evidence: "<<evidencePath<<"\n";
    if(!pcapPath.empty())o<<"PCAP: "<<pcapPath<<"\n";
    o<<"\n"<<fingerprint.toText()<<"\nLAB VALIDATOR PHASES\n--------------------\n";for(const auto&p:phases){o<<"["<<p.verdict<<"] "<<p.id<<" // "<<p.title<<"\n    health: "<<p.healthAfter.toText()<<"\n";for(const auto&n:p.notes)o<<"    note: "<<n<<"\n";for(const auto&x:p.responses)o<<"    "<<x.testName<<" -> SIP "<<x.statusCode<<" "<<x.reason<<" // "<<std::fixed<<std::setprecision(1)<<x.latencyMs<<" ms\n";}
    if(!options.requestedPublicId.empty()){o<<"\nFOCUSED PUBLIC CANDIDATE: "<<options.requestedPublicId<<"\n"<<"Applicability: "<<(candidateApplicability.empty()?"UNKNOWN":candidateApplicability)<<"\n"<<"Safe validator coverage: ";if(candidateValidators.empty())o<<"PRECONDITIONS ONLY // no CVE-specific safe behavioral module mapped";else for(std::size_t i=0;i<candidateValidators.size();++i)o<<(i?", ":"")<<candidateValidators[i];o<<"\nMapping is description-driven and does not execute the public exploit payload.\n";}
    if(!applicability.entries.empty())o<<"\n"<<applicability.toText();else if(options.includePublicIntel)o<<"\nNo matching public CVE/EDB applicability entry was established for the requested/current fingerprint.\n";
    o<<"\n"<<correlation.toText()<<"\n"<<baselineDiff.toText();if(!warnings.empty()){o<<"\nHARNESS WARNINGS\n";for(const auto&w:warnings)o<<" - "<<w<<"\n";}return o.str();
}

} // namespace switchghost
