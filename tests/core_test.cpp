#include "switchghost/AuditPipeline.h"
#include "switchghost/Baseline.h"
#include "switchghost/ExploitEngine.h"
#include "switchghost/LabHarness.h"
#include "switchghost/PcapAnalyzer.h"
#include "switchghost/SecurityAnalyzers.h"
#include "switchghost/SipRegistrar.h"
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#ifndef _WIN32
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
using namespace switchghost;

static void require(bool ok,const std::string&msg){if(!ok)throw std::runtime_error(msg);}

#ifndef _WIN32
static int udpListener(std::uint16_t&port){int fd=::socket(AF_INET,SOCK_DGRAM,0);require(fd>=0,"socket failed");sockaddr_in sa{};sa.sin_family=AF_INET;sa.sin_addr.s_addr=htonl(INADDR_LOOPBACK);sa.sin_port=0;require(::bind(fd,reinterpret_cast<sockaddr*>(&sa),sizeof(sa))==0,"bind failed");socklen_t sl=sizeof(sa);require(::getsockname(fd,reinterpret_cast<sockaddr*>(&sa),&sl)==0,"getsockname failed");port=ntohs(sa.sin_port);timeval tv{3,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));return fd;}
#endif

int main(){try{
#ifndef _WIN32
    std::string labReason;require(!LabHarness::targetAllowed("127.0.0.1",false,{},&labReason),"lab policy accepted target without operator confirmation");require(LabHarness::targetAllowed("127.0.0.1",true,{},&labReason),"lab policy rejected loopback target");require(!LabHarness::targetAllowed("8.8.8.8",true,{},&labReason),"lab policy accepted public-routable target");require(!LabHarness::targetAllowed("127.0.0.1",true,{"10.0.0.10"},&labReason),"lab exact allowlist failed to narrow scope");require(LabHarness::targetAllowed("127.0.0.1",true,{"127.0.0.1"},&labReason),"lab exact allowlist rejected intended target");LabReport labFormat;labFormat.sessionId="fixture";labFormat.options.host="127.0.0.1";labFormat.policyDecision="fixture private target";labFormat.before.reachable=true;labFormat.after.reachable=true;require(labFormat.toText().find("CTF LAB HARNESS")!=std::string::npos,"lab report formatter failed");

    std::uint16_t port=0;int fd=udpListener(port);bool gotProbe=false;
    std::thread server([&]{char b[8192];sockaddr_in peer{};socklen_t pl=sizeof(peer);auto n=recvfrom(fd,b,sizeof(b),0,reinterpret_cast<sockaddr*>(&peer),&pl);if(n<=0)return;gotProbe=true;const char*resp="SIP/2.0 200 OK\r\nServer: Asterisk/20.5.1\r\nAllow: INVITE, ACK, OPTIONS, REGISTER, REFER\r\nSupported: timer, replaces\r\nContent-Length: 0\r\n\r\n";sendto(fd,resp,std::strlen(resp),0,reinterpret_cast<sockaddr*>(&peer),pl);});
    auto probe=PbxAudit::serviceProbe("127.0.0.1",port,AuditTransport::Udp,1000);server.join();close(fd);require(gotProbe,"service probe request was not received");require(probe.statusCode==200,"service probe did not receive 200");auto fp=AuditPipeline::fingerprintFromProbe(probe);require(fp.product=="Asterisk","fingerprint product mismatch");require(fp.version=="20.5.1","fingerprint version mismatch");require(!fp.capabilities.empty(),"fingerprint capabilities missing");


    // Multi-evidence fingerprinting must still identify a PBX family when banners
    // are suppressed but a Digest realm or management surface leaks a vendor clue.
    AuditResponse quiet;quiet.target="127.0.0.1";quiet.statusCode=401;quiet.authenticate="Digest realm=\"Asterisk\", nonce=\"abc\", qop=\"auth\"";auto quietFp=AuditPipeline::fingerprintFromResponses({quiet});require(quietFp.family=="Asterisk"&&quietFp.score>=40,"realm-only Asterisk-family fingerprint failed");auto webFp=AuditPipeline::fingerprintFromResponses({},"<title>FreePBX Administration</title>");require(webFp.product=="FreePBX"&&webFp.score>=150,"management-web FreePBX fingerprint failed");

    // Differential extension enumeration: three random-invalid controls return 404,
    // extension 100 returns 200, and extension 101 matches the 404 baseline.
    std::uint16_t eport=0;int efd=udpListener(eport);std::thread enumServer([&]{bool saw100=false,saw101=false;for(int i=0;i<8&&!(saw100&&saw101);++i){char b[8192];sockaddr_in peer{};socklen_t pl=sizeof(peer);auto n=recvfrom(efd,b,sizeof(b),0,reinterpret_cast<sockaddr*>(&peer),&pl);if(n<=0)return;std::string req(b,static_cast<std::size_t>(n));saw100=saw100||req.find("sip:100@")!=std::string::npos;saw101=saw101||req.find("sip:101@")!=std::string::npos;const char*ok="SIP/2.0 200 OK\r\nServer: LabPBX\r\nContent-Length: 0\r\n\r\n";const char*missing="SIP/2.0 404 Not Found\r\nServer: LabPBX\r\nContent-Length: 0\r\n\r\n";const char*resp=req.find("sip:100@")!=std::string::npos?ok:missing;sendto(efd,resp,std::strlen(resp),0,reinterpret_cast<sockaddr*>(&peer),pl);}});auto enumerated=PbxAudit::extensionAudit("127.0.0.1",100,101,eport,AuditTransport::Udp,150,1000);enumServer.join();close(efd);require(enumerated.size()==2,"extension enumeration result count mismatch");require(enumerated[0].classification=="LIKELY EXISTS","extension 100 should classify as likely exists");require(enumerated[1].classification=="LIKELY ABSENT","extension 101 should classify as likely absent");require(enumerated[0].controlStatusCode==404&&enumerated[1].controlStatusCode==404,"extension control baseline mismatch");

    std::uint16_t aport=0;int afd=udpListener(aport);bool gotRewrite=false;
    std::thread algServer([&]{char b[8192];sockaddr_in peer{};socklen_t pl=sizeof(peer);auto n=recvfrom(afd,b,sizeof(b),0,reinterpret_cast<sockaddr*>(&peer),&pl);if(n<=0)return;std::string req(b,static_cast<std::size_t>(n));gotRewrite=req.find("198.18.0.77:5099")!=std::string::npos;const char*resp="SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 198.18.0.77:5099;branch=z9hG4bK-test;rport=44444;received=203.0.113.9\r\nContent-Length: 0\r\n\r\n";sendto(afd,resp,std::strlen(resp),0,reinterpret_cast<sockaddr*>(&peer),pl);});
    auto rewrite=PbxAudit::rewriteAudit("127.0.0.1",aport,AuditTransport::Udp,1000);algServer.join();close(afd);require(gotRewrite,"rewrite sentinel was not sent");bool preserve=false;for(const auto&f:rewrite.findings)if(f.title=="Via sent-by sentinel preserved")preserve=true;require(preserve,"rewrite preservation finding missing");

    std::uint16_t sport=0;int sfd=udpListener(sport);unsigned stateSeen=0;
    std::thread stateServer([&]{for(unsigned i=0;i<3;++i){char b[8192];sockaddr_in peer{};socklen_t pl=sizeof(peer);auto n=recvfrom(sfd,b,sizeof(b),0,reinterpret_cast<sockaddr*>(&peer),&pl);if(n<=0)continue;std::string req(b,static_cast<std::size_t>(n));++stateSeen;const bool bye=req.rfind("BYE ",0)==0;const char*ok="SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n";const char*reject="SIP/2.0 481 Call/Transaction Does Not Exist\r\nContent-Length: 0\r\n\r\n";const char*resp=bye?ok:reject;sendto(sfd,resp,std::strlen(resp),0,reinterpret_cast<sockaddr*>(&peer),pl);}});auto state=PbxAudit::stateMachineAudit("127.0.0.1",sport,AuditTransport::Udp,1000);stateServer.join();close(sfd);require(stateSeen==3&&state.size()==3,"state-machine canary count mismatch");bool stateAccepted=false;for(const auto&r:state)for(const auto&f:r.findings)if(f.title=="State-machine boundary accepted")stateAccepted=true;require(stateAccepted,"state-machine acceptance finding missing");

    std::uint16_t cport=0;int cfd=udpListener(cport);unsigned regSeen=0;
    std::thread canaryServer([&]{for(unsigned i=0;i<2;++i){char b[8192];sockaddr_in peer{};socklen_t pl=sizeof(peer);auto n=recvfrom(cfd,b,sizeof(b),0,reinterpret_cast<sockaddr*>(&peer),&pl);if(n<=0)continue;std::string req(b,static_cast<std::size_t>(n));++regSeen;const bool wildcard=req.find("Contact: *")!=std::string::npos;const char*ok="SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n";const char*auth="SIP/2.0 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"lab\", nonce=\"x\"\r\nContent-Length: 0\r\n\r\n";const char*resp=wildcard?ok:auth;sendto(cfd,resp,std::strlen(resp),0,reinterpret_cast<sockaddr*>(&peer),pl);}});auto canary=PbxAudit::registrarCanaryAudit("127.0.0.1",cport,AuditTransport::Udp,1000);canaryServer.join();close(cfd);require(regSeen==2&&canary.size()==2,"registrar canary count mismatch");bool wildcardAccepted=false;for(const auto&r:canary)for(const auto&f:r.findings)if(f.title=="Wildcard de-registration accepted")wildcardAccepted=true;require(wildcardAccepted,"registrar wildcard canary finding missing");

    AuditResult assaultFixture;assaultFixture.options.host="pbx.example";assaultFixture.fingerprint.product="Asterisk";assaultFixture.fingerprint.version="20.5.1";assaultFixture.fingerprint.score=150;assaultFixture.postureFindings.push_back({"WARN","Digest MD5 advertised","fixture"});assaultFixture.postureFindings.push_back({"HIGH","Account-response oracle","fixture"});ExtensionAuditEntry ex;ex.extension="100";ex.classification="LIKELY EXISTS";assaultFixture.extensions.push_back(ex);auto assault=ExploitEngine::correlate(assaultFixture,state);require(assault.exposureScore>0,"carrier-assault score missing");bool authChain=false;for(const auto&c:assault.chains)if(c.name=="ACCOUNT DISCOVERY -> AUTH PRESSURE")authChain=true;require(authChain,"carrier-assault auth chain missing");require(assault.toText().find("CARRIER ASSAULT DECK")!=std::string::npos,"carrier-assault formatter failed");

    std::uint16_t rport=0;int rfd=udpListener(rport);bool gotAuth=false;
    std::thread registrar([&]{char b[16384];sockaddr_in peer{};socklen_t pl=sizeof(peer);auto n=recvfrom(rfd,b,sizeof(b),0,reinterpret_cast<sockaddr*>(&peer),&pl);if(n<=0)return;std::string first(b,static_cast<std::size_t>(n));if(first.find("REGISTER sip:127.0.0.1 SIP/2.0")==std::string::npos)return;const char*challenge="SIP/2.0 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"lab\", nonce=\"abcdef123456\", algorithm=MD5, qop=\"auth\"\r\nServer: MockRegistrar\r\nContent-Length: 0\r\n\r\n";sendto(rfd,challenge,std::strlen(challenge),0,reinterpret_cast<sockaddr*>(&peer),pl);n=recvfrom(rfd,b,sizeof(b),0,reinterpret_cast<sockaddr*>(&peer),&pl);if(n<=0)return;std::string second(b,static_cast<std::size_t>(n));gotAuth=second.find("Authorization: Digest")!=std::string::npos&&second.find("CSeq: 2 REGISTER")!=std::string::npos;const char*ok="SIP/2.0 200 OK\r\nServer: MockRegistrar\r\nContent-Length: 0\r\n\r\n";sendto(rfd,ok,std::strlen(ok),0,reinterpret_cast<sockaddr*>(&peer),pl);});
    SipCredentials creds;creds.domain="127.0.0.1";creds.registrar="127.0.0.1";creds.username="1001";creds.password="secret";creds.port=rport;auto rr=SipRegistrar::registerAccount(creds,1000);registrar.join();close(rfd);require(gotAuth,"authenticated REGISTER was not observed");require(rr.registered&&rr.statusCode==200,"optional SIP registration failed");require(rr.realm=="lab","SIP realm mismatch");

    auto topo=TopologyInspector::analyzeText("Via: SIP/2.0/UDP 10.20.30.40:5060\r\nContact: <sip:x@pbx01.internal>\r\n","unit fixture");bool privateFound=false,hostFound=false;for(const auto&f:topo.findings){if(f.title=="Private topology address disclosed")privateFound=true;if(f.title=="Internal hostname disclosed")hostFound=true;}require(privateFound&&hostFound,"topology leak analyzer missed fixture leaks");

    AuditResponse auth;auth.authenticate="Digest realm=\"lab\", nonce=\"same\", algorithm=MD5, qop=\"auth\"";AuditResponse auth2=auth;auto authReport=AuthInspector::analyze({auth,auth2});bool md5=false,reuse=false;for(const auto&f:authReport.findings){if(f.title=="Digest MD5 advertised")md5=true;if(f.title=="Digest nonce reused across probes")reuse=true;}require(md5&&reuse,"deep auth analyzer missed MD5/nonce reuse");

    AuditResult oldRun;oldRun.options.host="pbx.example";oldRun.options.port=5060;oldRun.fingerprint.product="Asterisk";oldRun.fingerprint.version="20.5";oldRun.highCount=1;oldRun.postureFindings.push_back({"HIGH","Old finding","fixture"});auto oldBase=BaselineStore::fromAudit(oldRun);AuditResult newRun=oldRun;newRun.fingerprint.version="20.8";newRun.highCount=0;newRun.postureFindings.clear();newRun.postureFindings.push_back({"PASS","Patched","fixture"});const auto baselineFile=std::filesystem::temp_directory_path()/"switchghost-core-test.sgb";BaselineStore::save(baselineFile.string(),oldBase);auto loadedBase=BaselineStore::load(baselineFile.string());std::error_code bec;std::filesystem::remove(baselineFile,bec);require(loadedBase.version==oldBase.version&&loadedBase.findingKeys==oldBase.findingKeys,"baseline save/load round trip failed");auto diff=BaselineStore::diff(loadedBase,BaselineStore::fromAudit(newRun));require(diff.changed,"baseline diff did not detect changes");require(!diff.newFindings.empty()&&!diff.resolvedFindings.empty(),"baseline finding changes missing");

    PcapAuditReport pr;pr.path="fixture.pcapng";pr.sipPackets=2;pr.findings.push_back({"WARN","Plain RTP profile advertised","fixture"});require(pr.toText().find("OFFLINE PCAP AUDIT")!=std::string::npos,"PCAP report formatter failed");

    // Vulnerability-intelligence integration using a fake curl. This verifies
    // fingerprint-driven NVD + Exploit-DB + CISA KEV correlation without live web access.
    const auto idir=std::filesystem::temp_directory_path()/"switchghost-fake-intel";std::filesystem::create_directories(idir);const auto curl=idir/"curl";const auto cache=idir/"cache";
    {std::ofstream f(curl);f<<R"SH(#!/bin/sh
out=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    http*) url="$1"; shift ;;
    *) shift ;;
  esac
done
case "$url" in
  *services.nvd.nist.gov*)
    cat <<'OUT'
{"vulnerabilities":[{"cve":{"id":"CVE-2026-1111","descriptions":[{"lang":"en","value":"Asterisk test vulnerability"}]}}]}
OUT
    ;;
  *known_exploited_vulnerabilities.json*)
    cat <<'OUT'
{"vulnerabilities":[{"cveID":"CVE-2026-1111","vendorProject":"Sangoma","product":"Asterisk","vulnerabilityName":"Asterisk test issue"}]}
OUT
    ;;
  *files_exploits.csv*)
    cat > "$out" <<'OUT'
id,file,description,date,author,type,platform,port
99999,exploits/linux/remote/99999.txt,Asterisk 20.5.1 Test SIP Issue,2026-01-01,Tester,remote,linux,5060
OUT
    ;;
  *) exit 22 ;;
esac
)SH";}chmod(curl.c_str(),0700);const char*intelOldPath=std::getenv("PATH");const std::string intelSavedPath=intelOldPath?intelOldPath:"";const char*oldCache=std::getenv("XDG_CACHE_HOME");const std::string savedCache=oldCache?oldCache:"";const bool hadCache=oldCache&&*oldCache;const std::string intelPath=idir.string()+":"+intelSavedPath;setenv("PATH",intelPath.c_str(),1);setenv("XDG_CACHE_HOME",cache.c_str(),1);Fingerprint intelFp;intelFp.vendor="Sangoma";intelFp.product="Asterisk";intelFp.version="20.5.1";auto intelText=AuditPipeline::vulnerabilityLookup(intelFp,10);setenv("PATH",intelSavedPath.c_str(),1);if(hadCache)setenv("XDG_CACHE_HOME",savedCache.c_str(),1);else unsetenv("XDG_CACHE_HOME");std::error_code iec;std::filesystem::remove_all(idir,iec);require(intelText.find("CVE-2026-1111")!=std::string::npos,"NVD vulnerability-intel correlation failed");require(intelText.find("EDB-99999")!=std::string::npos,"Exploit-DB vulnerability-intel correlation failed");require(intelText.find("CISA KEV")!=std::string::npos&&intelText.find("Asterisk test issue")!=std::string::npos,"CISA KEV vulnerability-intel correlation failed");

    intelFp.score=200;intelFp.family="Asterisk";AuditResponse observed;observed.target="pbx.example";observed.statusCode=200;auto applicability=AuditPipeline::validateApplicability(intelFp,intelText,{observed}).toText();require(applicability.find("[MATCHED] EDB-99999")!=std::string::npos,"exploit applicability exact-version validation failed");require(applicability.find("does not execute exploit payloads")!=std::string::npos,"applicability safety boundary missing");

    // Offline PCAP parser integration using a fake tshark in PATH: validates the
    // passive module without needing Wireshark installed in the test container.
    const auto tdir=std::filesystem::temp_directory_path()/"switchghost-fake-tshark";std::filesystem::create_directories(tdir);const auto tshark=tdir/"tshark";const auto fakePcap=tdir/"fixture.pcapng";
    {std::ofstream f(fakePcap);f<<"fixture";} {std::ofstream f(tshark);f<<"#!/bin/sh\ncat <<'OUT'\nSession Initiation Protocol\nRequest-Line: REGISTER sip:pbx.example SIP/2.0\nVia: SIP/2.0/UDP 10.20.30.40:5060\nWWW-Authenticate: Digest realm=\\\"lab\\\", nonce=\\\"abc\\\", algorithm=MD5, qop=\\\"auth\\\"\nMedia Protocol: RTP/AVP\nUser-Agent: LabPhone/1.0\nOUT\n";}chmod(tshark.c_str(),0700);const char*oldPath=std::getenv("PATH");const std::string savedPath=oldPath?oldPath:"";const std::string fakePath=tdir.string()+":"+savedPath;setenv("PATH",fakePath.c_str(),1);auto passive=PcapAnalyzer::analyze(fakePcap.string(),3000);setenv("PATH",savedPath.c_str(),1);std::error_code pec;std::filesystem::remove_all(tdir,pec);require(passive.sipPackets>=1,"passive PCAP parser did not detect SIP");require(!passive.methods.empty()&&passive.methods.front()=="REGISTER","passive PCAP parser did not extract REGISTER");bool pcapMd5=false,pcapRtp=false,pcapTopo=false;for(const auto&f:passive.findings){if(f.title=="Digest MD5 observed in capture")pcapMd5=true;if(f.title=="Plain RTP profile advertised")pcapRtp=true;if(f.title=="Private topology address disclosed")pcapTopo=true;}require(pcapMd5&&pcapRtp&&pcapTopo,"passive PCAP security findings incomplete");

    std::cout<<"SwitchGhost 0.6 lab-harness/carrier-assault/fingerprint/enum/intel/security/baseline/PCAP/optional-SIP tests passed\n";
#else
    std::cout<<"SwitchGhost core test skipped on Windows\n";
#endif
    return 0;
}catch(const std::exception&e){std::cerr<<"SwitchGhost core test failed: "<<e.what()<<"\n";return 1;}}
