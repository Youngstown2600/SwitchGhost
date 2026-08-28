#include "switchghost/SecurityAnalyzers.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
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
std::string oneLine(std::string s){for(char&c:s)if(c=='\r'||c=='\n'||c=='\t')c=' ';return trim(s);}

bool privateIpv4(const std::string& ip){
    unsigned a=0,b=0,c=0,d=0;char tail=0;
    if(std::sscanf(ip.c_str(),"%u.%u.%u.%u%c",&a,&b,&c,&d,&tail)!=4||a>255||b>255||c>255||d>255)return false;
    return a==10||a==127||(a==169&&b==254)||(a==172&&b>=16&&b<=31)||(a==192&&b==168)||(a==100&&b>=64&&b<=127);
}

std::string authParam(const std::string& challenge,const std::string& key){
    std::regex r("(?:^|[,\\s])"+key+R"(\s*=\s*(?:\"([^\"]*)\"|([^,\s]+)))",std::regex::icase);std::smatch m;
    if(std::regex_search(challenge,m,r)) return m[1].matched?m[1].str():m[2].str();
    return {};
}

void addUnique(std::vector<AuditFinding>& out,std::set<std::string>& seen,std::string severity,std::string title,std::string detail){
    const auto key=severity+"|"+title+"|"+detail;if(seen.insert(key).second)out.push_back({std::move(severity),std::move(title),std::move(detail)});
}

#ifndef _WIN32
std::string runProgram(const std::vector<std::string>& args,unsigned timeoutMs,int*exitCode=nullptr){
    if(args.empty()) return {};
    int pipefd[2];
    if(pipe(pipefd)!=0) return {};
    posix_spawn_file_actions_t actions;posix_spawn_file_actions_init(&actions);posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0);posix_spawn_file_actions_adddup2(&actions,pipefd[1],STDOUT_FILENO);posix_spawn_file_actions_adddup2(&actions,pipefd[1],STDERR_FILENO);posix_spawn_file_actions_addclose(&actions,pipefd[0]);
    std::vector<std::string> copy=args;std::vector<char*> argv;for(auto&s:copy)argv.push_back(s.data());argv.push_back(nullptr);pid_t pid=-1;int rc=posix_spawnp(&pid,argv[0],&actions,nullptr,argv.data(),environ);posix_spawn_file_actions_destroy(&actions);close(pipefd[1]);if(rc!=0){close(pipefd[0]);if(exitCode)*exitCode=rc;return{};}
    int flags=fcntl(pipefd[0],F_GETFL,0);fcntl(pipefd[0],F_SETFL,flags|O_NONBLOCK);std::string out;std::array<char,4096> buf{};const auto start=std::chrono::steady_clock::now();int status=0;bool done=false;
    while(!done){for(;;){auto n=read(pipefd[0],buf.data(),buf.size());if(n>0)out.append(buf.data(),static_cast<std::size_t>(n));else break;}auto w=waitpid(pid,&status,WNOHANG);if(w==pid){done=true;break;}if(w<0){done=true;break;}if(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count()>timeoutMs){kill(pid,SIGTERM);std::this_thread::sleep_for(std::chrono::milliseconds(80));kill(pid,SIGKILL);waitpid(pid,&status,0);status=124<<8;done=true;break;}std::this_thread::sleep_for(std::chrono::milliseconds(25));}
    fcntl(pipefd[0],F_SETFL,flags);for(;;){auto n=read(pipefd[0],buf.data(),buf.size());if(n>0)out.append(buf.data(),static_cast<std::size_t>(n));else break;}close(pipefd[0]);if(exitCode)*exitCode=WIFEXITED(status)?WEXITSTATUS(status):124;return out;
}
#endif

bool outputNegotiated(const std::string& out){const auto l=lower(out);return l.find("protocol version:")!=std::string::npos||l.find("protocol  :")!=std::string::npos||l.find("cipher is")!=std::string::npos;}
}

std::string AnalyzerReport::toText()const{std::ostringstream o;o<<title<<"\n"<<std::string(title.size(),'-')<<"\n";if(findings.empty())o<<"No findings generated.\n";for(const auto&f:findings)o<<"["<<f.severity<<"] "<<f.title<<" — "<<f.detail<<"\n";if(!notes.empty())o<<notes<<"\n";return o.str();}

AnalyzerReport TopologyInspector::analyzeText(const std::string& text,const std::string& sourceLabel){
    AnalyzerReport r;r.title="TOPOLOGY LEAK ANALYSIS";std::set<std::string> seen;
    const std::regex ipre(R"(\b(?:\d{1,3}\.){3}\d{1,3}\b)");std::istringstream in(text);std::string line;
    while(std::getline(in,line)){
        const auto ll=lower(line);const bool relevant=ll.find("via:")!=std::string::npos||ll.find("contact:")!=std::string::npos||ll.find("record-route:")!=std::string::npos||ll.find("route:")!=std::string::npos||ll.find("received=")!=std::string::npos||ll.find("c= in ip4")!=std::string::npos||ll.find("connection information")!=std::string::npos||ll.find("o=")!=std::string::npos;
        if(relevant){for(std::sregex_iterator i(line.begin(),line.end(),ipre),e;i!=e;++i){const auto ip=(*i).str();if(privateIpv4(ip))addUnique(r.findings,seen,"WARN","Private topology address disclosed",sourceLabel+" exposed "+ip+" in: "+oneLine(line));}}
        if(ll.find("fc00:")!=std::string::npos||ll.find("fd00:")!=std::string::npos||ll.find("fe80:")!=std::string::npos)addUnique(r.findings,seen,"WARN","Private/link-local IPv6 disclosed",sourceLabel+" exposed an internal IPv6 address in: "+oneLine(line));
        static const std::regex hn(R"(([A-Za-z0-9_-]+\.(?:local|lan|internal|corp|localdomain|home))\b)",std::regex::icase);
        for(std::sregex_iterator i(line.begin(),line.end(),hn),e;i!=e;++i)addUnique(r.findings,seen,"WARN","Internal hostname disclosed",sourceLabel+" exposed internal hostname "+(*i)[1].str()+" in: "+oneLine(line));
    }
    if(r.findings.empty())r.findings.push_back({"PASS","No obvious private topology leakage","No RFC1918/link-local addresses or common internal DNS suffixes were found in the inspected SIP/SDP text."});
    r.notes="Topology findings are heuristic. SBCs may intentionally expose selected addresses; confirm against the intended trust boundary.";return r;
}

AnalyzerReport TopologyInspector::analyzeResponses(const std::vector<AuditResponse>& responses){std::ostringstream all;for(const auto&x:responses)if(!x.rawResponse.empty())all<<"# "<<x.testName<<"\n"<<x.rawResponse<<"\n";return analyzeText(all.str(),"active SIP response");}

AnalyzerReport AuthInspector::analyze(const std::vector<AuditResponse>& responses){
    AnalyzerReport r;r.title="DIGEST AUTH HARDENING ANALYSIS";std::set<std::string> seen,nonces;unsigned challenges=0;
    for(const auto&x:responses){if(x.authenticate.empty())continue;++challenges;const auto a=lower(x.authenticate);const auto alg=lower(authParam(x.authenticate,"algorithm"));const auto qop=lower(authParam(x.authenticate,"qop"));const auto realm=authParam(x.authenticate,"realm");const auto nonce=authParam(x.authenticate,"nonce");
        if(a.find("basic")!=std::string::npos)addUnique(r.findings,seen,"HIGH","Basic SIP authentication advertised","A challenge advertised Basic authentication; require Digest or stronger authenticated transport policy.");
        if(alg.empty())addUnique(r.findings,seen,"WARN","Digest algorithm not declared","Challenge omits algorithm=; RFC Digest defaults historically imply MD5. Explicitly configure a modern algorithm where endpoints support it.");
        else if(alg.find("md5")!=std::string::npos)addUnique(r.findings,seen,"WARN","Digest MD5 advertised","Challenge uses "+alg+". Prefer SHA-256/SHA-512-256 where interoperability permits.");
        else if(alg.find("sha-256")!=std::string::npos||alg.find("sha-512-256")!=std::string::npos)addUnique(r.findings,seen,"PASS","Modern Digest algorithm advertised","Challenge advertises "+alg+".");
        if(qop.empty())addUnique(r.findings,seen,"WARN","Digest qop absent","Challenge does not advertise qop=auth; review replay protection and legacy compatibility settings.");
        else if(qop.find("auth")!=std::string::npos)addUnique(r.findings,seen,"PASS","Digest qop=auth available","Challenge advertises qop "+qop+".");
        if(!realm.empty())addUnique(r.findings,seen,"INFO","Digest realm disclosed","Authentication realm: "+realm+".");
        if(!nonce.empty()){if(!nonces.insert(nonce).second)addUnique(r.findings,seen,"WARN","Digest nonce reused across probes","The same nonce appeared in more than one separate challenge. Review nonce lifetime and replay controls.");}
        if(a.find("stale=true")!=std::string::npos)addUnique(r.findings,seen,"INFO","Digest stale nonce signaling observed","The server advertised stale=true during the observed challenge flow.");
    }
    if(challenges==0)r.findings.push_back({"INFO","No Digest challenge captured","No WWW-Authenticate/Proxy-Authenticate challenge was available for deep authentication posture analysis."});
    r.notes="This module analyzes challenge policy only. It does not crack passwords or attempt credential recovery.";return r;
}

TlsPosture TlsInspector::inspect(const std::string& host,std::uint16_t port,unsigned timeoutMs){
    if(host.empty()) throw std::runtime_error("TLS inspector requires a host");
    TlsPosture r;r.host=host;r.port=port;
#ifdef _WIN32
    r.handshake="Deep TLS inspection is implemented for Unix builds.";r.findings.push_back({"INFO","TLS inspector unavailable","Use Linux, FreeBSD, or macOS for the OpenSSL-backed deep TLS module."});return r;
#else
    const std::string endpoint=host+":"+std::to_string(port);int rc=0;r.handshake=runProgram({"openssl","s_client","-connect",endpoint,"-servername",host,"-brief","-no_ign_eof"},timeoutMs,&rc);
    if(r.handshake.empty()||!outputNegotiated(r.handshake)){r.findings.push_back({"WARN","SIP TLS handshake not confirmed","No successful TLS session was observed on "+endpoint+"."});return r;}
    const auto lh=lower(r.handshake);if(lh.find("tlsv1.3")!=std::string::npos)r.findings.push_back({"PASS","TLS 1.3 negotiated","Primary handshake negotiated TLS 1.3."});else if(lh.find("tlsv1.2")!=std::string::npos)r.findings.push_back({"PASS","TLS 1.2 negotiated","Primary handshake negotiated TLS 1.2."});
    if(lh.find("rc4")!=std::string::npos||lh.find("3des")!=std::string::npos||lh.find("des-cbc3")!=std::string::npos||lh.find("cipher is null")!=std::string::npos||lh.find("export")!=std::string::npos||lh.find("adh-")!=std::string::npos)r.findings.push_back({"HIGH","Weak TLS cipher negotiated","The primary handshake selected a legacy/anonymous/null cipher family. Restrict the SIP-TLS cipher policy."});
    if(lh.find("verification: ok")!=std::string::npos||lh.find("verify return code: 0")!=std::string::npos)r.findings.push_back({"PASS","Certificate chain verification succeeded","OpenSSL reported a successful certificate trust-chain verification result."});else r.findings.push_back({"WARN","Certificate chain verification not clean","OpenSSL did not report a clean trust-chain result; inspect issuing CA trust, intermediates, and self-signed certificates."});
    for(const auto&spec:std::vector<std::pair<std::string,std::string>>{{"-tls1","TLS 1.0"},{"-tls1_1","TLS 1.1"}}){int vrc=0;auto out=runProgram({"openssl","s_client","-connect",endpoint,"-servername",host,spec.first,"-brief","-no_ign_eof"},std::min(timeoutMs,3500u),&vrc);if(vrc==0&&outputNegotiated(out))r.findings.push_back({"HIGH","Legacy TLS accepted",spec.second+" successfully negotiated on the SIP-TLS port."});}
    for(const auto&spec:std::vector<std::pair<std::string,std::string>>{{"-tls1_2","TLS 1.2"},{"-tls1_3","TLS 1.3"}}){int vrc=0;auto out=runProgram({"openssl","s_client","-connect",endpoint,"-servername",host,spec.first,"-brief","-no_ign_eof"},std::min(timeoutMs,3500u),&vrc);if(vrc==0&&outputNegotiated(out))r.findings.push_back({"PASS",spec.second+" supported",spec.second+" successfully negotiated during the version-specific check."});}
    int certRc=0;const auto certDump=runProgram({"openssl","s_client","-connect",endpoint,"-servername",host,"-showcerts","-no_ign_eof"},timeoutMs,&certRc);
    const auto begin=certDump.find("-----BEGIN CERTIFICATE-----");const auto end=certDump.find("-----END CERTIFICATE-----",begin);
    if(begin!=std::string::npos&&end!=std::string::npos){const auto pem=certDump.substr(begin,end-begin+std::strlen("-----END CERTIFICATE-----"));const auto tmp=std::filesystem::temp_directory_path()/("switchghost-cert-"+std::to_string(static_cast<unsigned long>(::getpid()))+".pem");{std::ofstream f(tmp);f<<pem<<"\n";}int xrc=0;r.certificate=runProgram({"openssl","x509","-in",tmp.string(),"-noout","-subject","-issuer","-dates","-ext","subjectAltName"},3000,&xrc);int nowRc=0;runProgram({"openssl","x509","-in",tmp.string(),"-noout","-checkend","0"},2000,&nowRc);int soonRc=0;runProgram({"openssl","x509","-in",tmp.string(),"-noout","-checkend","2592000"},2000,&soonRc);if(nowRc!=0)r.findings.push_back({"HIGH","Certificate expired","The leaf certificate failed openssl x509 -checkend 0."});else if(soonRc!=0)r.findings.push_back({"WARN","Certificate expires within 30 days","The leaf certificate will expire within approximately 30 days."});else r.findings.push_back({"PASS","Certificate validity window healthy","The leaf certificate is valid for more than 30 days."});int idRc=0;const bool numericHost=host.find_first_not_of("0123456789.:")==std::string::npos;runProgram({"openssl","x509","-in",tmp.string(),"-noout",numericHost?"-checkip":"-checkhost",host},2000,&idRc);if(idRc==0)r.findings.push_back({"PASS","Certificate identity matches target",std::string("Leaf certificate identity matches ")+host+"."});else r.findings.push_back({"WARN","Certificate hostname/SAN mismatch","Leaf certificate identity did not match "+host+" using OpenSSL's certificate identity check."});if(!r.certificate.empty())r.findings.push_back({"INFO","Certificate identity captured",oneLine(r.certificate.substr(0,std::min<std::size_t>(r.certificate.size(),500)))});std::error_code ec;std::filesystem::remove(tmp,ec);}
    else r.findings.push_back({"WARN","Leaf certificate not extracted","A TLS session was observed but a PEM leaf certificate was not found in OpenSSL output."});
    return r;
#endif
}

std::string TlsPosture::toText()const{std::ostringstream o;o<<"DEEP SIP-TLS POSTURE\n--------------------\nTarget: "<<host<<":"<<port<<"\n";for(const auto&f:findings)o<<"["<<f.severity<<"] "<<f.title<<" — "<<f.detail<<"\n";if(!certificate.empty())o<<"\nCertificate\n"<<certificate<<"\n";if(!handshake.empty())o<<"\nOpenSSL handshake excerpt\n"<<handshake.substr(0,std::min<std::size_t>(handshake.size(),6000))<<"\n";return o.str();}

} // namespace switchghost
