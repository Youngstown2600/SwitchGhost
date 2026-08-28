#include "switchghost/PcapAnalyzer.h"
#include "switchghost/SecurityAnalyzers.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <filesystem>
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
#ifndef _WIN32
std::string runProgram(const std::vector<std::string>& args,unsigned timeoutMs,int*exitCode=nullptr){
    if(args.empty()) return {};
    int pipefd[2];
    if(pipe(pipefd)!=0) return {};
    posix_spawn_file_actions_t a;posix_spawn_file_actions_init(&a);posix_spawn_file_actions_addopen(&a,STDIN_FILENO,"/dev/null",O_RDONLY,0);posix_spawn_file_actions_adddup2(&a,pipefd[1],STDOUT_FILENO);posix_spawn_file_actions_adddup2(&a,pipefd[1],STDERR_FILENO);posix_spawn_file_actions_addclose(&a,pipefd[0]);std::vector<std::string> copy=args;std::vector<char*> argv;for(auto&s:copy)argv.push_back(s.data());argv.push_back(nullptr);pid_t pid=-1;int rc=posix_spawnp(&pid,argv[0],&a,nullptr,argv.data(),environ);posix_spawn_file_actions_destroy(&a);close(pipefd[1]);if(rc!=0){close(pipefd[0]);if(exitCode)*exitCode=rc;return{};}int flags=fcntl(pipefd[0],F_GETFL,0);fcntl(pipefd[0],F_SETFL,flags|O_NONBLOCK);std::string out;std::array<char,8192>b{};const auto start=std::chrono::steady_clock::now();int status=0;bool done=false;while(!done){for(;;){auto n=read(pipefd[0],b.data(),b.size());if(n>0)out.append(b.data(),static_cast<std::size_t>(n));else break;}auto w=waitpid(pid,&status,WNOHANG);if(w==pid){done=true;break;}if(w<0){done=true;break;}if(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count()>timeoutMs){kill(pid,SIGTERM);std::this_thread::sleep_for(std::chrono::milliseconds(80));kill(pid,SIGKILL);waitpid(pid,&status,0);status=124<<8;done=true;break;}std::this_thread::sleep_for(std::chrono::milliseconds(30));}fcntl(pipefd[0],F_SETFL,flags);for(;;){auto n=read(pipefd[0],b.data(),b.size());if(n>0)out.append(b.data(),static_cast<std::size_t>(n));else break;}close(pipefd[0]);if(exitCode)*exitCode=WIFEXITED(status)?WEXITSTATUS(status):124;return out;
}
#endif

bool pathExecutable(const std::filesystem::path&p){std::error_code ec;return std::filesystem::is_regular_file(p,ec)&&!ec;}
void uniquePush(std::vector<std::string>&v,const std::string&s){if(!s.empty()&&std::find(v.begin(),v.end(),s)==v.end())v.push_back(s);}
void addFinding(std::vector<AuditFinding>&v,std::set<std::string>&seen,std::string sev,std::string title,std::string detail){auto k=sev+"|"+title+"|"+detail;if(seen.insert(k).second)v.push_back({std::move(sev),std::move(title),std::move(detail)});}
}

bool PcapAnalyzer::available(){
#ifdef _WIN32
    return false;
#else
    const char*path=std::getenv("PATH");if(!path)return false;std::stringstream ss(path);std::string dir;while(std::getline(ss,dir,':')){if(dir.empty())dir=".";if(pathExecutable(std::filesystem::path(dir)/"tshark"))return true;}return false;
#endif
}

PcapAuditReport PcapAnalyzer::analyze(const std::string&path,unsigned timeoutMs){
    if(path.empty()) throw std::runtime_error("PCAP path is required");
    if(!std::filesystem::is_regular_file(path)) throw std::runtime_error("PCAP file not found: "+path);
    if(!available()) throw std::runtime_error("tshark is required for offline PCAP/PCAPNG analysis. Install Wireshark/tshark; no packets are transmitted by this module.");
    PcapAuditReport r;r.path=path;
#ifdef _WIN32
    throw std::runtime_error("PCAP analyzer is implemented for Unix builds");
#else
    int rc=0;const auto out=runProgram({"tshark","-n","-r",path,"-Y","sip","-V"},timeoutMs,&rc);if(rc!=0&&out.empty())throw std::runtime_error("tshark could not decode the capture");r.analyzerOutput=out.substr(0,std::min<std::size_t>(out.size(),24000));
    std::set<std::string> seenFindings;
    std::regex req(R"(Request-Line:\s*([A-Z][A-Z0-9_-]+)\s+sips?:)",std::regex::icase);for(std::sregex_iterator i(out.begin(),out.end(),req),e;i!=e;++i){++r.sipRequests;++r.sipPackets;std::string m=(*i)[1].str();std::transform(m.begin(),m.end(),m.begin(),[](unsigned char c){return static_cast<char>(std::toupper(c));});uniquePush(r.methods,m);}
    std::regex resp(R"(Status-Line:\s*SIP/2\.0\s+([0-9]{3}))",std::regex::icase);for(std::sregex_iterator i(out.begin(),out.end(),resp),e;i!=e;++i){++r.sipResponses;++r.sipPackets;}
    if(r.sipPackets==0){std::regex sipProto(R"(Session Initiation Protocol)",std::regex::icase);for(std::sregex_iterator i(out.begin(),out.end(),sipProto),e;i!=e;++i)++r.sipPackets;}
    std::regex ipv4(R"((?:Src|Source):\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3}).*?(?:Dst|Destination):\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3}))",std::regex::icase);for(std::sregex_iterator i(out.begin(),out.end(),ipv4),e;i!=e;++i){uniquePush(r.endpoints,(*i)[1].str());uniquePush(r.endpoints,(*i)[2].str());}
    std::regex banner(R"((?:Server|User-Agent):\s*([^\r\n]+))",std::regex::icase);for(std::sregex_iterator i(out.begin(),out.end(),banner),e;i!=e;++i)uniquePush(r.banners,(*i)[1].str());
    const auto lo=lower(out);if(lo.find("www-authenticate:")!=std::string::npos||lo.find("proxy-authenticate:")!=std::string::npos){if(lo.find("algorithm=md5")!=std::string::npos)addFinding(r.findings,seenFindings,"WARN","Digest MD5 observed in capture","A SIP Digest challenge in the capture advertises MD5.");if(lo.find("qop=\"auth\"")!=std::string::npos||lo.find("qop=auth")!=std::string::npos)addFinding(r.findings,seenFindings,"PASS","Digest qop=auth observed","Captured authentication challenges advertise qop=auth.");}
    if(lo.find("authorization: digest")!=std::string::npos||lo.find("proxy-authorization: digest")!=std::string::npos)addFinding(r.findings,seenFindings,"INFO","Digest credentials present in capture","The PCAP contains SIP Digest Authorization material. Treat captures as sensitive evidence even though passwords are not present in plaintext.");
    if(lo.find("rtp/avp")!=std::string::npos)addFinding(r.findings,seenFindings,"WARN","Plain RTP profile advertised","SDP contains RTP/AVP, indicating unencrypted RTP was offered or negotiated in at least one observed session.");
    if(lo.find("rtp/savp")!=std::string::npos||lo.find("rtp/savpf")!=std::string::npos||lo.find("udp/tls/rtp/savp")!=std::string::npos)addFinding(r.findings,seenFindings,"PASS","Secure RTP profile observed","SDP contains an SRTP-capable secure media profile.");
    if(lo.find("a=crypto:")!=std::string::npos)addFinding(r.findings,seenFindings,"PASS","SDES-SRTP keying observed","Captured SDP contains a=crypto keying attributes. Handle the PCAP as highly sensitive because key material may be present.");
    if(lo.find("a=fingerprint:")!=std::string::npos)addFinding(r.findings,seenFindings,"PASS","DTLS-SRTP fingerprint observed","Captured SDP contains DTLS fingerprint attributes.");
    auto topo=TopologyInspector::analyzeText(out,"offline PCAP");for(const auto&f:topo.findings){if(f.severity=="PASS"&&r.sipPackets==0)continue;addFinding(r.findings,seenFindings,f.severity,f.title,f.detail);}
    if(!r.banners.empty())addFinding(r.findings,seenFindings,"INFO","PBX/SBC banners captured","One or more SIP Server/User-Agent banners were visible in the capture.");
    if(r.sipPackets==0)addFinding(r.findings,seenFindings,"INFO","No SIP decoded","tshark did not decode SIP messages from this capture. The file may contain other traffic, non-standard ports without Decode As, or encrypted signaling.");
    return r;
#endif
}

std::string PcapAuditReport::toText()const{std::ostringstream o;o<<"SWITCHGHOST 0.6.0 // OFFLINE PCAP AUDIT\n"<<"PASSIVE MODULE — no packets transmitted\n\nFile: "<<path<<"\nSIP decoded: "<<sipPackets<<" messages ("<<sipRequests<<" requests / "<<sipResponses<<" responses)\n";if(!methods.empty()){o<<"Methods: ";for(std::size_t i=0;i<methods.size();++i)o<<(i?", ":"")<<methods[i];o<<"\n";}if(!endpoints.empty()){o<<"Endpoints:\n";for(const auto&s:endpoints)o<<"  - "<<s<<"\n";}if(!banners.empty()){o<<"Banners:\n";for(const auto&s:banners)o<<"  - "<<s<<"\n";}o<<"\nSECURITY FINDINGS\n-----------------\n";for(const auto&f:findings)o<<"["<<f.severity<<"] "<<f.title<<" — "<<f.detail<<"\n";o<<"\nAnalyst note: PCAP conclusions depend on what traffic was captured and how tshark decoded it. Encrypted or non-standard-port signaling may require additional decode context.\n";return o.str();}

} // namespace switchghost
