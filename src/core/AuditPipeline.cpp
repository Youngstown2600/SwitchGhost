#include "switchghost/AuditPipeline.h"
#include "switchghost/SecurityAnalyzers.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>
#ifndef _WIN32
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
#endif

namespace switchghost {
namespace {
std::string lower(std::string s){for(char&c:s)c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));return s;}
std::string trim(std::string s){while(!s.empty()&&std::isspace(static_cast<unsigned char>(s.front())))s.erase(s.begin());while(!s.empty()&&std::isspace(static_cast<unsigned char>(s.back())))s.pop_back();return s;}
std::vector<std::string> splitTokens(std::string s){for(char&c:s)if(c==';')c=',';std::vector<std::string> out;std::stringstream ss(s);std::string x;while(std::getline(ss,x,',')){x=trim(x);if(!x.empty())out.push_back(x);}return out;}
std::string urlEncode(const std::string&s){static const char*hex="0123456789ABCDEF";std::string o;for(unsigned char c:s){if(std::isalnum(c)||c=='-'||c=='_'||c=='.'||c=='~')o+=static_cast<char>(c);else{o+='%';o+=hex[c>>4];o+=hex[c&15];}}return o;}
std::string jsonUnescape(std::string s){std::string o;o.reserve(s.size());for(std::size_t i=0;i<s.size();++i){if(s[i]=='\\'&&i+1<s.size()){const char n=s[++i];if(n=='n'||n=='r'||n=='t')o+=' ';else if(n=='"'||n=='\\'||n=='/')o+=n;else{o+='\\';o+=n;}}else o+=s[i];}return o;}
std::vector<std::string> csvFields(const std::string&line){std::vector<std::string> out;std::string cur;bool quoted=false;for(std::size_t i=0;i<line.size();++i){char c=line[i];if(c=='"'){if(quoted&&i+1<line.size()&&line[i+1]=='"'){cur+='"';++i;}else quoted=!quoted;}else if(c==','&&!quoted){out.push_back(cur);cur.clear();}else cur+=c;}out.push_back(cur);return out;}
std::filesystem::path cacheDir(){if(const char*x=std::getenv("XDG_CACHE_HOME");x&&*x)return std::filesystem::path(x)/"switchghost";if(const char*h=std::getenv("HOME");h&&*h)return std::filesystem::path(h)/".cache"/"switchghost";return std::filesystem::temp_directory_path()/"switchghost-cache";}
bool usefulNeedle(const std::string&v){auto x=lower(v);return x.size()>=3&&x!="sip"&&x!="pbx"&&x!="sbc"&&x!="phone"&&x!="system"&&x!="communications"&&x!="project";}
std::vector<std::string> intelNeedles(const Fingerprint&fp){std::vector<std::string> out;auto add=[&](std::string v){v=trim(lower(v));if(usefulNeedle(v)&&std::find(out.begin(),out.end(),v)==out.end())out.push_back(v);};add(fp.product);add(fp.family);add(fp.vendor);std::stringstream ss(fp.product);std::string w;while(ss>>w)add(w);if(!fp.version.empty())add(fp.version);return out;}
bool intelLineMatches(const std::string&line,const Fingerprint&fp){const auto ll=lower(line);const auto needles=intelNeedles(fp);bool product=false;for(const auto&n:needles){if(n==lower(fp.version))continue;if(ll.find(n)!=std::string::npos){product=true;break;}}if(!product)return false;if(fp.version.empty())return true;return ll.find(lower(fp.version))!=std::string::npos||ll.find(lower(fp.product))!=std::string::npos;}
std::string extractVersion(const std::string&banner,const std::string&needle){auto p=lower(banner).find(lower(needle));if(p==std::string::npos)return{};p+=needle.size();while(p<banner.size()&&(banner[p]=='/'||banner[p]=='-'||banner[p]=='_'||std::isspace(static_cast<unsigned char>(banner[p]))))++p;std::string v;while(p<banner.size()){char c=banner[p++];if(std::isalnum(static_cast<unsigned char>(c))||c=='.'||c=='-'||c=='_')v+=c;else break;}return v;}

#ifndef _WIN32
std::string runProgramCapture(const std::vector<std::string>&args,unsigned timeoutMs,int*exitCode=nullptr){if(args.empty())return{};int pipefd[2];if(pipe(pipefd)!=0)return{};posix_spawn_file_actions_t a;posix_spawn_file_actions_init(&a);posix_spawn_file_actions_addopen(&a,STDIN_FILENO,"/dev/null",O_RDONLY,0);posix_spawn_file_actions_adddup2(&a,pipefd[1],STDOUT_FILENO);posix_spawn_file_actions_adddup2(&a,pipefd[1],STDERR_FILENO);posix_spawn_file_actions_addclose(&a,pipefd[0]);std::vector<std::string> copy=args;std::vector<char*> argv;for(auto&s:copy)argv.push_back(s.data());argv.push_back(nullptr);pid_t pid=-1;int rc=posix_spawnp(&pid,argv[0],&a,nullptr,argv.data(),environ);posix_spawn_file_actions_destroy(&a);close(pipefd[1]);if(rc!=0){close(pipefd[0]);if(exitCode)*exitCode=rc;return{};}int flags=fcntl(pipefd[0],F_GETFL,0);fcntl(pipefd[0],F_SETFL,flags|O_NONBLOCK);std::string out;std::array<char,4096>b{};const auto start=std::chrono::steady_clock::now();int status=0;bool done=false;while(!done){for(;;){auto n=read(pipefd[0],b.data(),b.size());if(n>0)out.append(b.data(),static_cast<std::size_t>(n));else break;}auto w=waitpid(pid,&status,WNOHANG);if(w==pid){done=true;break;}if(w<0){done=true;break;}if(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count()>timeoutMs){kill(pid,SIGTERM);std::this_thread::sleep_for(std::chrono::milliseconds(80));kill(pid,SIGKILL);waitpid(pid,&status,0);status=124<<8;done=true;break;}std::this_thread::sleep_for(std::chrono::milliseconds(20));}fcntl(pipefd[0],F_SETFL,flags);for(;;){auto n=read(pipefd[0],b.data(),b.size());if(n>0)out.append(b.data(),static_cast<std::size_t>(n));else break;}close(pipefd[0]);if(exitCode)*exitCode=WIFEXITED(status)?WEXITSTATUS(status):1;return out;}
#else
std::string runProgramCapture(const std::vector<std::string>&,unsigned,int*exitCode=nullptr){if(exitCode)*exitCode=1;return{};}
#endif

void countFinding(const AuditFinding&f,AuditResult&r){const auto s=lower(f.severity);if(s=="high"||s=="critical")++r.highCount;else if(s=="warn"||s=="warning"||s=="medium")++r.warnCount;else if(s=="pass")++r.passCount;else ++r.infoCount;}

std::string targetMetadataEvidence(const std::string&host)
{
    std::string auxiliary;
#ifndef _WIN32
    for(const auto&url:{std::string("http://")+host+"/",std::string("https://")+host+"/"}){
        int rc=0;auto text=runProgramCapture({"curl","-ksSL","--connect-timeout","1","--max-time","2","--range","0-8191","-D","-","-A","SwitchGhost/0.4",url},2500,&rc);
        if(rc==0&&!text.empty()){if(text.size()>8192)text.resize(8192);auxiliary+="\n[management-web "+url+"]\n"+text;}
    }
#endif
    return auxiliary;
}
}

std::string AuditPipeline::profileName(AuditProfile p){return p==AuditProfile::Deep?"DEEP":"STANDARD";}
AuditProfile AuditPipeline::profileFromString(const std::string&t){auto v=lower(t);if(v=="standard"||v=="std")return AuditProfile::Standard;if(v=="deep")return AuditProfile::Deep;throw std::runtime_error("profile must be standard or deep");}
AuditOptions AuditPipeline::profileDefaults(AuditProfile p){AuditOptions o;o.profile=p;o.includeParserAudit=(p==AuditProfile::Deep);o.includeResilienceAudit=(p==AuditProfile::Deep);o.includeTlsAudit=true;o.includeVulnerabilityLookup=true;o.includeRewriteAudit=true;o.includeTopologyAnalysis=true;o.includeAuthHardeningAnalysis=true;o.includeExtensionAudit=false;return o;}

Fingerprint AuditPipeline::fingerprintFromProbe(const AuditResponse&probe)
{
    return fingerprintFromResponses({probe});
}

Fingerprint AuditPipeline::fingerprintFromResponses(const std::vector<AuditResponse>&responses,const std::string&auxiliaryEvidence)
{
    Fingerprint fp;
    if(!responses.empty())fp.host=responses.front().target;
    std::string corpus=auxiliaryEvidence;
    std::set<std::string> capabilities;
    for(const auto&r:responses){
        if(fp.serverBanner.empty()&&!r.server.empty())fp.serverBanner=r.server;
        if(fp.userAgentBanner.empty()&&!r.userAgent.empty())fp.userAgentBanner=r.userAgent;
        corpus+="\n"+r.server+"\n"+r.userAgent+"\n"+r.allow+"\n"+r.supported+"\n"+r.authenticate+"\n"+r.rawResponse;
        for(const auto&t:splitTokens(r.supported))capabilities.insert("Supported: "+t);
        for(const auto&t:splitTokens(r.allow))capabilities.insert("Method: "+t);
        if(fp.authRealm.empty()&&!r.authenticate.empty()){
            std::smatch m;
            if(std::regex_search(r.authenticate,m,std::regex(R"SG(realm\s*=\s*\"([^\"]+)\")SG",std::regex::icase)))fp.authRealm=m[1].str();
            else if(std::regex_search(r.authenticate,m,std::regex(R"SG(realm\s*=\s*([^,\s]+))SG",std::regex::icase)))fp.authRealm=m[1].str();
        }
    }
    fp.capabilities.assign(capabilities.begin(),capabilities.end());
    const auto lc=lower(corpus);

    struct Sig{const char*needle;const char*vendor;const char*product;const char*family;int weight;};
    static const Sig sigs[]={
        {"freepbx administration","Sangoma","FreePBX","Asterisk",180},{"freepbx","Sangoma","FreePBX","Asterisk",150},
        {"asterisk pbx","Sangoma/Digium","Asterisk","Asterisk",145},{"asterisk/","Sangoma/Digium","Asterisk","Asterisk",135},{"realm=\"asterisk\"","","Asterisk-family PBX","Asterisk",55},
        {"freeswitch","SignalWire","FreeSWITCH","FreeSWITCH",150},{"mod_sofia","SignalWire","FreeSWITCH","FreeSWITCH",80},{"sofia-sip","SignalWire","FreeSWITCH","FreeSWITCH",45},
        {"3cx phone system","3CX","3CX Phone System","3CX",180},{"3cxps","3CX","3CX Phone System","3CX",130},{"3cx","3CX","3CX Phone System","3CX",140},
        {"perimeta","Microsoft/Metaswitch","Perimeta SBC","Metaswitch",180},{"metaswitch","Microsoft/Metaswitch","Metaswitch","Metaswitch",145},
        {"audiocodes","AudioCodes","AudioCodes SBC","AudioCodes",155},{"mediant","AudioCodes","AudioCodes Mediant","AudioCodes",130},
        {"acme packet","Oracle","Oracle/Acme Packet SBC","Oracle SBC",160},{"oracle communications","Oracle","Oracle Communications SBC","Oracle SBC",145},
        {"sonus","Ribbon","Sonus/Ribbon SBC","Ribbon",145},{"ribbon","Ribbon","Ribbon SBC","Ribbon",130},{"genband","Ribbon/GENBAND","GENBAND","Ribbon",140},
        {"kamailio","Kamailio Project","Kamailio","Kamailio",150},{"opensips","OpenSIPS Project","OpenSIPS","OpenSIPS",150},
        {"broadworks","Cisco/BroadSoft","BroadWorks","BroadWorks",160},{"broadsoft","Cisco/BroadSoft","BroadWorks","BroadWorks",150},
        {"cisco unified","Cisco","Cisco Unified Communications","Cisco",150},{"cisco-sipgateway","Cisco","Cisco SIP Gateway","Cisco",130},{"cisco","Cisco","Cisco SIP/Unified Communications","Cisco",90},
        {"avaya","Avaya","Avaya SIP","Avaya",130},{"aura","Avaya","Avaya Aura","Avaya",140},
        {"grandstream ucm","Grandstream","Grandstream UCM","Grandstream",165},{"grandstream","Grandstream","Grandstream UCM","Grandstream",120},
        {"yeastar","Yeastar","Yeastar PBX","Yeastar",150},{"mitel","Mitel","Mitel SIP","Mitel",130},{"openscape","Unify","OpenScape","OpenScape",150},
        {"panasonic","Panasonic","Panasonic PBX","Panasonic",105},{"nec sv","NEC","NEC SV Series","NEC",135},{"elastix","3CX/Sangoma legacy","Elastix","Asterisk",145},
        {"fusionpbx","FusionPBX","FusionPBX","FreeSWITCH",160},{"issabel","Issabel","Issabel PBX","Asterisk",160}
    };
    struct Candidate{std::string vendor,product,family;int score{0};std::vector<FingerprintEvidence> evidence;};
    std::map<std::string,Candidate> candidates;
    for(const auto&sig:sigs){
        if(lc.find(sig.needle)==std::string::npos)continue;
        auto&c=candidates[sig.product];c.vendor=sig.vendor;c.product=sig.product;c.family=sig.family;c.score+=sig.weight;
        c.evidence.push_back({"protocol/banner/web evidence",std::string("matched '")+sig.needle+"'",sig.weight});
    }
    // Authentication realms often remain visible after Server/User-Agent hardening.
    if(!fp.authRealm.empty()){
        const auto realm=lower(fp.authRealm);
        auto addRealm=[&](const std::string&product,const std::string&vendor,const std::string&family,int weight,const std::string&needle){
            if(realm.find(needle)==std::string::npos)return;
            auto&c=candidates[product];
            c.vendor=vendor;c.product=product;c.family=family;c.score+=weight;
            c.evidence.push_back({"Digest realm","realm="+fp.authRealm,weight});
        };
        addRealm("Asterisk-family PBX","","Asterisk",55,"asterisk");addRealm("FreeSWITCH","SignalWire","FreeSWITCH",65,"freeswitch");addRealm("3CX Phone System","3CX","3CX",80,"3cx");addRealm("Grandstream UCM","Grandstream","Grandstream",70,"grandstream");
    }
    Candidate best;
    for(const auto&kv:candidates)if(kv.second.score>best.score)best=kv.second;
    if(best.score){
        fp.vendor=best.vendor;fp.product=best.product;fp.family=best.family;fp.score=best.score;fp.evidence=best.evidence;
        if(best.score>=150)fp.confidence="high (multi-evidence score "+std::to_string(best.score)+")";
        else if(best.score>=90)fp.confidence="medium (multi-evidence score "+std::to_string(best.score)+")";
        else fp.confidence="low (heuristic score "+std::to_string(best.score)+")";
        // Try the strongest recognizable product/family tokens for a disclosed version.
        const std::vector<std::string> needles={fp.product,fp.family,"asterisk","freeswitch","3cx","perimeta","metaswitch","audiocodes","grandstream","broadworks","kamailio","opensips"};
        for(const auto&n:needles){if(n.empty())continue;auto v=extractVersion(corpus,n);if(!v.empty()&&std::any_of(v.begin(),v.end(),[](unsigned char c){return std::isdigit(c);})) {fp.version=v;break;}}
    }else{
        const bool responsive=std::any_of(responses.begin(),responses.end(),[](const AuditResponse&r){return r.statusCode!=0;});
        fp.product="Unknown SIP/PBX platform";fp.confidence=responsive?"low (responsive SIP service; vendor banners suppressed)":"unknown";fp.score=responsive?10:0;
        if(responsive)fp.evidence.push_back({"SIP behavior","one or more SIP methods received a response",10});
    }
    return fp;
}

Fingerprint AuditPipeline::fingerprintTarget(const std::string&host,std::uint16_t port,AuditTransport transport,unsigned timeoutMs)
{
    if(host.empty())throw std::runtime_error("fingerprint target is required");
    std::vector<AuditResponse> responses;
    responses.push_back(PbxAudit::serviceProbe(host,port,transport,timeoutMs));
    responses.push_back(PbxAudit::authenticationAudit(host,"switchghost-fingerprint",port,transport,timeoutMs));
    auto methods=PbxAudit::methodAudit(host,port,transport,std::min(timeoutMs,1200u));responses.insert(responses.end(),methods.begin(),methods.end());
    const auto alt=transport==AuditTransport::Udp?AuditTransport::Tcp:AuditTransport::Udp;
    responses.push_back(PbxAudit::serviceProbe(host,port,alt,std::min(timeoutMs,1000u)));
    std::string auxiliary=targetMetadataEvidence(host);
    try{auxiliary+="\n"+TlsInspector::inspect(host,5061,2500).toText();}catch(...){ }
    return fingerprintFromResponses(responses,auxiliary);
}

std::string Fingerprint::toText()const
{
    std::ostringstream o;o<<"SWITCHGHOST // MULTI-EVIDENCE PBX FINGERPRINT\nTarget: "<<host<<"\nProduct: "<<product<<"\n";
    if(!vendor.empty())o<<"Vendor: "<<vendor<<"\n";
    if(!family.empty())o<<"Family: "<<family<<"\n";
    if(!version.empty())o<<"Version: "<<version<<"\n";
    o<<"Confidence: "<<confidence<<"\nScore: "<<score<<"\n";if(!serverBanner.empty())o<<"Server: "<<serverBanner<<"\n";if(!userAgentBanner.empty())o<<"User-Agent: "<<userAgentBanner<<"\n";if(!authRealm.empty())o<<"Digest realm: "<<authRealm<<"\n";
    if(!evidence.empty()){o<<"Evidence:\n";for(const auto&e:evidence)o<<"  +"<<e.weight<<" ["<<e.source<<"] "<<e.signal<<"\n";}
    if(!capabilities.empty()){o<<"Capabilities:\n";for(const auto&c:capabilities)o<<"  - "<<c<<"\n";}return o.str();
}

std::string AuditPipeline::vulnerabilityLookup(const Fingerprint&fp,unsigned maxResults){
    if(maxResults<1)maxResults=1;
    if(maxResults>25)maxResults=25;
    std::ostringstream o;
    o<<"VULNERABILITY INTEL // MULTI-SOURCE CORRELATION\n"
     <<"Metadata/research links only; SwitchGhost does not download or execute exploit payloads.\n";
    if(fp.product.empty()||fp.product.find("Unknown")!=std::string::npos){o<<"No recognized product fingerprint; lookup skipped.\n";return o.str();}
    const std::string lookupProduct=(fp.product.find("family")!=std::string::npos&&!fp.family.empty())?fp.family:fp.product;
    const std::string query=lookupProduct+(fp.version.empty()?"":" "+fp.version);
    o<<"Fingerprint: "<<fp.product;
    if(!fp.version.empty())o<<" "<<fp.version;
    if(!fp.vendor.empty())o<<" // "<<fp.vendor;
    o<<"\nQuery: "<<query<<"\n\n";

    unsigned totalHits=0;

    // NIST NVD CVE metadata.
    o<<"[NVD] CVE SEARCH\n";
    const std::string nvdUrl="https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch="+urlEncode(query)+"&resultsPerPage="+std::to_string(maxResults);
    std::vector<std::string> nvdArgs={"curl","-fsSL","--connect-timeout","5","--max-time","18","-A","SwitchGhost/0.4",nvdUrl};
    if(const char*k=std::getenv("NVD_API_KEY");k&&*k)nvdArgs.insert(nvdArgs.end()-1,{"-H",std::string("apiKey:")+k});
    int nvdRc=0;const auto json=runProgramCapture(nvdArgs,21000,&nvdRc);
    if(nvdRc!=0||json.empty())o<<"  lookup unavailable (curl/API/network error)\n";
    else{
        std::regex objre(R"SG(\"id\"\s*:\s*\"(CVE-[0-9]{4}-[0-9]+)\"[\s\S]{0,5000}?\"lang\"\s*:\s*\"en\"\s*,\s*\"value\"\s*:\s*\"([^\"]*)\")SG");
        std::set<std::string> seen;unsigned shown=0;
        for(std::sregex_iterator i(json.begin(),json.end(),objre),e;i!=e&&shown<maxResults;++i){const auto id=(*i)[1].str();if(!seen.insert(id).second)continue;auto desc=jsonUnescape((*i)[2].str());if(desc.size()>220)desc=desc.substr(0,217)+"...";o<<"  "<<id<<" — "<<desc<<"\n"<<"    https://nvd.nist.gov/vuln/detail/"<<id<<"\n";++shown;++totalHits;}
        if(shown==0){std::regex idre(R"(\"id\"\s*:\s*\"(CVE-[0-9]{4}-[0-9]+)\")");for(std::sregex_iterator i(json.begin(),json.end(),idre),e;i!=e&&shown<maxResults;++i){const auto id=(*i)[1].str();if(!seen.insert(id).second)continue;o<<"  "<<id<<" — NVD match\n    https://nvd.nist.gov/vuln/detail/"<<id<<"\n";++shown;++totalHits;}}
        if(shown==0)o<<"  no CVE IDs returned for this fingerprint query\n";
    }

    // Exploit-DB public metadata index. Cache for seven days to avoid repeated downloads.
    o<<"\n[EXPLOIT-DB] PUBLIC EXPLOIT METADATA\n";
    const auto dir=cacheDir();const auto csv=dir/"exploitdb-files.csv";std::error_code ec;std::filesystem::create_directories(dir,ec);bool refresh=!std::filesystem::exists(csv,ec);if(!refresh){auto age=std::filesystem::file_time_type::clock::now()-std::filesystem::last_write_time(csv,ec);if(!ec&&age>std::chrono::hours(24*7))refresh=true;}
    if(refresh){const auto tmp=csv.string()+".tmp";const std::vector<std::string> urls={"https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv","https://raw.githubusercontent.com/offensive-security/exploitdb/master/files_exploits.csv"};bool ok=false;for(const auto&url:urls){int rc=0;runProgramCapture({"curl","-fsSL","--connect-timeout","6","--max-time","30","-A","SwitchGhost/0.4","-o",tmp,url},35000,&rc);if(rc==0&&std::filesystem::is_regular_file(tmp,ec)&&std::filesystem::file_size(tmp,ec)>100){std::filesystem::rename(tmp,csv,ec);if(ec){std::filesystem::remove(csv,ec);ec.clear();std::filesystem::rename(tmp,csv,ec);}if(!ec){ok=true;break;}}std::filesystem::remove(tmp,ec);}if(!ok)o<<"  metadata refresh unavailable; using cache if present\n";}
    std::ifstream edb(csv);unsigned edbShown=0;if(edb){std::string line;std::getline(edb,line);while(edbShown<maxResults&&std::getline(edb,line)){if(!intelLineMatches(line,fp))continue;const auto f=csvFields(line);if(f.size()<3||f[0].empty())continue;const std::string id=f[0],path=f.size()>1?f[1]:"",title=f[2];o<<"  EDB-"<<id<<" — "<<title<<"\n    https://www.exploit-db.com/exploits/"<<id;if(!path.empty())o<<" // index path: "<<path;o<<"\n";++edbShown;++totalHits;}if(edbShown==0)o<<"  no matching Exploit-DB metadata entries found in the current index\n";}else o<<"  Exploit-DB metadata cache unavailable; curl/network access is required for the first refresh\n";

    // CISA Known Exploited Vulnerabilities catalog: useful prioritization signal.
    o<<"\n[CISA KEV] KNOWN-EXPLOITED PRIORITY CHECK\n";
    int kevRc=0;const auto kev=runProgramCapture({"curl","-fsSL","--connect-timeout","5","--max-time","18","-A","SwitchGhost/0.4","https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},21000,&kevRc);unsigned kevShown=0;
    if(kevRc!=0||kev.empty())o<<"  catalog lookup unavailable (curl/network error)\n";
    else{
        std::regex kevObj(R"SG(\{[^\{\}]*\"cveID\"\s*:\s*\"(CVE-[0-9]{4}-[0-9]+)\"[^\{\}]*\})SG");
        for(std::sregex_iterator i(kev.begin(),kev.end(),kevObj),e;i!=e&&kevShown<maxResults;++i){const std::string obj=(*i)[0].str();if(!intelLineMatches(obj,fp))continue;std::smatch m;std::string name;if(std::regex_search(obj,m,std::regex(R"SG(\"vulnerabilityName\"\s*:\s*\"([^\"]+)\")SG")))name=jsonUnescape(m[1].str());o<<"  "<<(*i)[1].str()<<" — "<<(name.empty()?"CISA KEV match":name)<<"\n";++kevShown;++totalHits;}
        if(kevShown==0)o<<"  no current KEV entry matched this product fingerprint\n";
    }

    o<<"\nCORRELATION SUMMARY\n  metadata hits: "<<totalHits<<"\n"
     <<"  confidence: fingerprint-driven lead generation only\n"
     <<"  verify exact installed build/module versions and vendor advisories before declaring a target vulnerable.\n";
    return o.str();
}


ApplicabilityReport AuditPipeline::validateApplicability(const Fingerprint&fp,const std::string&intel,const std::vector<AuditResponse>&responses)
{
    ApplicabilityReport report;report.target=fp.host;
    std::istringstream in(intel);std::string line,section="UNKNOWN";
    const bool sipReachable=std::any_of(responses.begin(),responses.end(),[](const AuditResponse&r){return r.statusCode!=0;});
    const bool authObserved=std::any_of(responses.begin(),responses.end(),[](const AuditResponse&r){return r.statusCode==401||r.statusCode==407||!r.authenticate.empty();});
    const bool strongFingerprint=fp.score>=90&&fp.product.find("Unknown")==std::string::npos;
    auto add=[&](const std::string&id,const std::string&title){
        ApplicabilityEntry e;e.source=section;e.id=id;e.title=title;
        e.evidence.push_back("fingerprint: "+fp.product+(fp.version.empty()?std::string{}:" "+fp.version)+" (score "+std::to_string(fp.score)+")");
        if(sipReachable)e.evidence.push_back("SIP service responded to bounded SwitchGhost probes");
        if(authObserved)e.evidence.push_back("SIP authentication boundary/challenge behavior was observable");
        const auto lt=lower(title);const auto lp=lower(fp.product);const auto lf=lower(fp.family);
        const bool productMention=!lp.empty()&&lt.find(lp)!=std::string::npos;
        const bool familyMention=!lf.empty()&&lt.find(lf)!=std::string::npos;
        const bool exactVersion=!fp.version.empty()&&lt.find(lower(fp.version))!=std::string::npos;
        if(!strongFingerprint){e.verdict="UNKNOWN";e.confidence="low";e.evidence.push_back("vendor/product fingerprint is not strong enough to verify exploit preconditions");}
        else if(exactVersion){e.verdict="MATCHED";e.confidence="high";e.evidence.push_back("public exploit/CVE metadata explicitly mentions the remotely observed version");}
        else if(productMention||familyMention){e.verdict="LIKELY";e.confidence=fp.version.empty()?"low":"medium";e.evidence.push_back(fp.version.empty()?"product family matches, but target version was not remotely disclosed":"product matches; source metadata did not provide an exact-version confirmation");}
        else{e.verdict="LIKELY";e.confidence="low";e.evidence.push_back("entry was returned by product-driven public-intel correlation, but title alone does not confirm exact applicability");}
        if((lt.find("web")!=std::string::npos||lt.find("http")!=std::string::npos||lt.find("cgi")!=std::string::npos)){
            const bool webEvidence=std::any_of(fp.evidence.begin(),fp.evidence.end(),[](const FingerprintEvidence&x){return lower(x.source).find("web")!=std::string::npos;});
            if(!webEvidence)e.evidence.push_back("web-management exposure was not independently confirmed on the two default web surfaces");
        }
        if(lt.find("auth")!=std::string::npos&&!authObserved)e.evidence.push_back("authentication behavior required by this class of issue was not observed");
        report.entries.push_back(std::move(e));
    };
    while(std::getline(in,line)){
        if(line.find("[NVD]")!=std::string::npos){section="NVD";continue;}
        if(line.find("[EXPLOIT-DB]")!=std::string::npos){section="Exploit-DB";continue;}
        if(line.find("[CISA KEV]")!=std::string::npos){section="CISA KEV";continue;}
        std::smatch m;
        if(std::regex_search(line,m,std::regex(R"((CVE-[0-9]{4}-[0-9]+)\s+—\s+(.+))")))add(m[1].str(),m[2].str());
        else if(std::regex_search(line,m,std::regex(R"((EDB-[0-9]+)\s+—\s+(.+))")))add(m[1].str(),m[2].str());
    }
    return report;
}

std::string ApplicabilityReport::toText()const
{
    std::ostringstream o;o<<"EXPLOIT APPLICABILITY VALIDATION // NON-DESTRUCTIVE\n"
                          <<"Target: "<<(target.empty()?"(not supplied)":target)<<"\n"
                          <<"Validation checks fingerprint/version/service preconditions only; it does not execute exploit payloads or prove compromise.\n";
    if(entries.empty()){o<<"No public-intel entries were available to validate.\n";return o.str();}
    for(const auto&e:entries){o<<"\n["<<e.verdict<<"] "<<e.id<<" // "<<e.source<<" // confidence "<<e.confidence<<"\n  "<<e.title<<"\n";for(const auto&x:e.evidence)o<<"    - "<<x<<"\n";}
    o<<"\nInterpretation: MATCHED means observed target preconditions align with the public metadata; it is not proof that exploitation will succeed.\n";
    return o.str();
}

AuditResult AuditPipeline::run(const AuditOptions&o,const ProgressCallback&progress)
{
    if(o.host.empty())throw std::runtime_error("target host is required");
    if(o.includeExtensionAudit&&(o.extensionFirst>o.extensionLast||o.extensionLast-o.extensionFirst+1>100))throw std::runtime_error("extension enumeration range must be ordered and capped at 100 entries");
    AuditResult r;r.options=o;
    const unsigned total=7+(o.includeRewriteAudit?1:0)+(o.includeParserAudit?1:0)+(o.includeResilienceAudit?1:0)+(o.includeExtensionAudit?1:0)+(o.includeTlsAudit?1:0)+(o.includeVulnerabilityLookup?1:0)+(o.includeTopologyAnalysis?1:0)+(o.includeAuthHardeningAnalysis?1:0);
    unsigned phase=0;auto step=[&](const std::string&s){++phase;if(progress)progress(phase,total,s);};auto append=[&](std::vector<AuditResponse>v){r.responses.insert(r.responses.end(),std::make_move_iterator(v.begin()),std::make_move_iterator(v.end()));};auto posture=[&](const AuditFinding&f){r.postureFindings.push_back(f);};auto user=o.usernameHint.empty()?"switchghost-audit":o.usernameHint;

    step("Primary SIP service/capability probe");auto primary=PbxAudit::serviceProbe(o.host,o.port,o.transport,o.timeoutMs);r.responses.push_back(primary);
    step("SIP method-policy audit");append(PbxAudit::methodAudit(o.host,o.port,o.transport,o.timeoutMs));
    step("Authentication challenge audit");r.responses.push_back(PbxAudit::authenticationAudit(o.host,user,o.port,o.transport,o.timeoutMs));
    step("Digest/account-oracle comparison");append(PbxAudit::digestOracleAudit(o.host,user,o.port,o.transport,o.timeoutMs));
    step("Standards/compliance probes");append(PbxAudit::complianceAudit(o.host,o.port,o.transport,o.timeoutMs));
    step("Alternate cleartext transport probe");auto altTransport=o.transport==AuditTransport::Udp?AuditTransport::Tcp:AuditTransport::Udp;auto alt=PbxAudit::serviceProbe(o.host,o.port,altTransport,std::min(o.timeoutMs,1200u));alt.testName="Alternate transport exposure probe";r.responses.push_back(alt);if(primary.statusCode&&alt.statusCode)posture({"INFO","UDP and TCP SIP both reachable","Both cleartext SIP transports responded. Confirm both are required and protected by equivalent ACL/rate-limit policy."});
    if(o.includeRewriteAudit){step("SIP ALG / signaling rewrite heuristic");r.responses.push_back(PbxAudit::rewriteAudit(o.host,o.port,o.transport,o.timeoutMs));}
    if(o.includeParserAudit){step("Bounded parser-normalization audit");append(PbxAudit::parserAbuseAudit(o.host,o.port,o.transport,o.timeoutMs));}
    if(o.includeResilienceAudit){step("Bounded rate/resilience audit");append(PbxAudit::resilienceAudit(o.host,o.port,o.transport,6,200,std::min(o.timeoutMs,1100u)));}
    if(o.includeExtensionAudit){step("Opt-in differential extension enumeration");r.extensions=PbxAudit::extensionAudit(o.host,o.extensionFirst,o.extensionLast,o.port,o.transport,250,std::min(o.timeoutMs,1200u));}
    if(o.includeTlsAudit){step("Deep SIP-TLS posture");try{auto tls=TlsInspector::inspect(o.host,o.tlsPort,5000);r.tlsSummary=tls.toText();for(const auto&f:tls.findings)posture(f);}catch(const std::exception&e){r.tlsSummary=std::string("Deep TLS audit unavailable: ")+e.what();posture({"WARN","SIP TLS audit unavailable",e.what()});}}

    step("Multi-evidence PBX/SBC fingerprint correlation");
    std::string auxiliary=targetMetadataEvidence(o.host);if(!r.tlsSummary.empty())auxiliary+="\n"+r.tlsSummary;
    r.fingerprint=fingerprintFromResponses(r.responses,auxiliary);
    if(!r.fingerprint.version.empty())posture({"WARN","Detailed product/version disclosure","Remote evidence disclosed "+r.fingerprint.product+" "+r.fingerprint.version+"."});
    else if(r.fingerprint.product.find("Unknown")==std::string::npos)posture({"INFO","PBX/SBC family fingerprinted","Multi-evidence correlation identified "+r.fingerprint.product+" without an exact remotely disclosed version."});

    if(o.includeVulnerabilityLookup){
        step("Public vulnerability intelligence + applicability correlation");
        r.vulnerabilitySummary=vulnerabilityLookup(r.fingerprint,15);
        if(r.vulnerabilitySummary.find("CVE-")!=std::string::npos||r.vulnerabilitySummary.find("EDB-")!=std::string::npos){
            posture({"WARN","Public vulnerability/exploit metadata matched fingerprint","NVD, Exploit-DB, or CISA metadata matched the fingerprint. SwitchGhost will validate observable preconditions without executing exploit payloads."});
            r.applicabilitySummary=validateApplicability(r.fingerprint,r.vulnerabilitySummary,r.responses).toText();
        }
    }
    if(o.includeTopologyAnalysis){step("Topology-leak correlation");auto t=TopologyInspector::analyzeResponses(r.responses);for(const auto&f:t.findings)posture(f);}
    if(o.includeAuthHardeningAnalysis){step("Deep Digest/auth hardening correlation");auto a=AuthInspector::analyze(r.responses);for(const auto&f:a.findings)posture(f);}
    for(const auto&x:r.responses)for(const auto&f:x.findings)countFinding(f,r);
    for(const auto&f:r.postureFindings)countFinding(f,r);
    return r;
}

std::string AuditResult::toText()const
{
    std::ostringstream o;o<<"SWITCHGHOST 0.6.0 // PBX AUDIT DECK\n"<<PbxAudit::warningText()<<"\n\nTARGET  "<<options.host<<":"<<options.port<<"/"<<PbxAudit::transportName(options.transport)<<"\nPROFILE "<<AuditPipeline::profileName(options.profile)<<"\nSCORE   HIGH "<<highCount<<"  WARN "<<warnCount<<"  PASS "<<passCount<<"  INFO "<<infoCount<<"\n\n"<<fingerprint.toText()<<"\nPRIORITY / CORRELATED FINDINGS\n------------------------------\n";
    for(const auto&f:postureFindings)o<<"["<<f.severity<<"] "<<f.title<<" — "<<f.detail<<"\n";
    o<<"\nDETAILED PROBES\n---------------\n";for(const auto&x:responses)o<<x.toText(false)<<"\n";
    if(!extensions.empty()){
        o<<"EXTENSION ENUMERATION // DIFFERENTIAL\n------------------------------------\n";
        o<<"Candidate  SIP   Latency   Delta     Classification     Confidence\n";
        for(const auto&e:extensions)o<<std::setw(10)<<std::left<<e.extension<<std::setw(6)<<e.statusCode<<std::setw(10)<<std::fixed<<std::setprecision(1)<<e.latencyMs<<std::setw(10)<<e.latencyDeltaMs<<std::setw(19)<<e.classification<<e.confidence<<"\n             control="<<e.controlStatusCode<<" / "<<e.controlLatencyMs<<" ms // "<<e.assessment<<"\n";
        o<<"\n";
    }
    if(!tlsSummary.empty())o<<tlsSummary<<"\n";
    if(!vulnerabilitySummary.empty())o<<vulnerabilitySummary<<"\n";
    if(!applicabilitySummary.empty())o<<applicabilitySummary<<"\n";
    std::set<std::string>rem;auto consider=[&](const AuditFinding&f){auto t=lower(f.title);if(t.find("unauthenticated")!=std::string::npos)rem.insert("Require authentication/authorization for state-changing SIP methods and restrict registration sources.");if(t.find("oracle")!=std::string::npos)rem.insert("Normalize externally visible authentication failures so valid and invalid accounts are harder to distinguish.");if(t.find("md5")!=std::string::npos||t.find("qop")!=std::string::npos)rem.insert("Harden SIP Digest policy: prefer modern algorithms, qop=auth, short-lived nonces, and TLS protection where endpoints support it.");if(t.find("parser")!=std::string::npos)rem.insert("Normalize and reject malformed or unknown SIP elements at the SBC/PBX edge.");if(t.find("rewrite")!=std::string::npos||t.find("alg")!=std::string::npos)rem.insert("If a signaling rewrite is suspected, compare packet captures on both sides of NAT/firewall/SBC boundaries and disable problematic SIP ALG behavior.");if(t.find("topology")!=std::string::npos||t.find("private")!=std::string::npos||t.find("internal hostname")!=std::string::npos)rem.insert("Review SBC topology hiding and SIP/SDP header normalization to avoid leaking internal addresses or hostnames.");if(t.find("tls")!=std::string::npos||t.find("certificate")!=std::string::npos)rem.insert("Validate SIP-TLS certificate identity/trust and require modern TLS protocols/ciphers.");if(t.find("version")!=std::string::npos)rem.insert("Reduce unauthenticated Server/User-Agent version disclosure where operationally practical.");if(t.find("vulnerability")!=std::string::npos)rem.insert("Verify exact PBX/SBC versions against vendor advisories and patch unsupported or vulnerable builds.");};for(const auto&x:responses)for(const auto&f:x.findings)consider(f);for(const auto&f:postureFindings)consider(f);if(!rem.empty()){o<<"PRIORITIZED REMEDIATION\n----------------------\n";unsigned n=1;for(const auto&s:rem)o<<n++<<". "<<s<<"\n";}o<<"\nAnalyst note: exploit applicability results verify observable preconditions only; they do not execute payloads or prove compromise.\n";return o.str();
}

} // namespace switchghost
