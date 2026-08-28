#include "switchghost/AuditPipeline.h"
#include "switchghost/Baseline.h"
#include "switchghost/ExploitEngine.h"
#include "switchghost/LabHarness.h"
#include "switchghost/PcapAnalyzer.h"
#include "switchghost/PbxAudit.h"
#include "switchghost/SipRegistrar.h"
#include "switchghost/SecurityAnalyzers.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace switchghost;

static void usage(){
    std::cout<<"SwitchGhost 0.6.0 // Carrier Assault + CTF Lab\n\n"
             <<"ACTIVE AUDIT — SIP account NOT required:\n"
             <<"  switchghost-cli audit <host> [port] [udp|tcp] [options]\n"
             <<"    --profile standard|deep    standard is bounded; deep adds parser + rate checks\n"
             <<"    --no-vulns --no-tls --no-rewrite --no-topology --no-auth-analysis\n"
             <<"    --parser --rate            explicitly enable bounded deep modules\n"
             <<"    --extensions FIRST LAST    opt-in, capped at 100 entries\n"
             <<"    --user USER                username hint for auth-oracle comparison only\n"
             <<"    --report FILE              save full text report\n"
             <<"    --baseline-out FILE        save structured baseline after audit\n"
             <<"    --baseline-diff FILE       compare this run with a saved baseline\n\n"
             <<"PASSIVE PCAP LAB — transmits nothing:\n"
             <<"  switchghost-cli pcap <capture.pcap|pcapng> [--report FILE]\n"
             <<"  switchghost-cli baseline-show <baseline.sgb>\n"
             <<"  switchghost-cli tls <host> [port]       deep TLS/certificate posture only\n"
             <<"  switchghost-cli fingerprint <host> [port] [udp|tcp]   multi-evidence SIP/web/TLS fingerprint\n"
             <<"  switchghost-cli intel <host> [port] [udp|tcp]   fingerprint + NVD/Exploit-DB/CISA KEV + applicability\n"
             <<"  switchghost-cli validate <host> [port] [udp|tcp]   non-destructive exploit-precondition validation\n"
             <<"  switchghost-cli intel-product <product> [version]   research a known product fingerprint\n"
             <<"  switchghost-cli extensions <host> <first> <last> [port] [udp|tcp] [--delay MS] [--report FILE]\n"
             <<"  switchghost-cli assault <host> [port] [udp|tcp] [--extensions FIRST LAST] [--user USER] [--report FILE]\n"
             <<"      deep audit + safe exploit-condition canaries + attack-chain correlation\n"
             <<"  switchghost-cli lab <host> [port] [udp|tcp] --lab-confirm [options]\n"
             <<"      private/loopback CTF harness with health fuse, evidence sealing, and safe validators\n"
             <<"      --id CVE-YYYY-NNNN|EDB-NNNN  focus public applicability evidence\n"
             <<"      --allow HOST                 exact private target allowlist (repeatable)\n"
             <<"      --evidence-dir DIR           save manifest/raw probes/baselines; enables optional PCAP\n"
             <<"      --pcap                       capture target SIP/TLS traffic with local tcpdump if permitted\n"
             <<"      --no-intel --no-digest --no-state --no-registrar --no-parser --no-rewrite\n\n"
             <<"OPTIONAL SIP REGISTRATION — independent from audit engine:\n"
             <<"  switchghost-cli register <domain> <registrar> <username> <password> [port] [udp|tcp]\n"
             <<"  switchghost-cli unregister <domain> <registrar> <username> <password> [port] [udp|tcp]\n\n"
             <<PbxAudit::warningText()<<"\n";
}

static void writeText(const std::string&path,const std::string&text){std::filesystem::path p(path);if(p.has_parent_path())std::filesystem::create_directories(p.parent_path());std::ofstream out(path,std::ios::trunc);if(!out)throw std::runtime_error("unable to write: "+path);out<<text;}

static std::string extensionReport(const std::string&host,std::uint16_t port,AuditTransport transport,const std::vector<ExtensionAuditEntry>&entries){
    std::ostringstream o;o<<"SWITCHGHOST 0.6.0 // EXTENSION ENUMERATION\nTarget: "<<host<<":"<<port<<"/"<<PbxAudit::transportName(transport)<<"\nRandom-invalid control baselining is used; classifications are differential and not proof of account ownership.\n\n";
    o<<"Candidate  SIP   Latency   Delta     Classification     Confidence\n";
    for(const auto&e:entries)o<<std::setw(10)<<std::left<<e.extension<<std::setw(6)<<e.statusCode<<std::setw(10)<<std::fixed<<std::setprecision(1)<<e.latencyMs<<std::setw(10)<<e.latencyDeltaMs<<std::setw(19)<<e.classification<<e.confidence<<"\n             control="<<e.controlStatusCode<<" / "<<e.controlLatencyMs<<" ms // "<<e.assessment<<"\n";
    return o.str();
}

int main(int argc,char**argv){try{
    if(argc<2){usage();return 1;}const std::string cmd=argv[1];
    if(cmd=="audit"){
        if(argc<3){usage();return 1;}
        AuditProfile selected=AuditProfile::Standard;
        for(int j=3;j<argc;++j)if(std::string(argv[j])=="--profile"){if(j+1>=argc)throw std::runtime_error("--profile requires standard or deep");selected=AuditPipeline::profileFromString(argv[j+1]);}
        AuditOptions o=AuditPipeline::profileDefaults(selected);o.host=argv[2];std::string reportPath,baselineOut,baselineDiff;int i=3;
        if(i<argc&&argv[i][0]!='-')o.port=static_cast<std::uint16_t>(std::stoul(argv[i++]));
        if(i<argc&&argv[i][0]!='-')o.transport=PbxAudit::transportFromString(argv[i++]);
        for(;i<argc;++i){const std::string a=argv[i];
            if(a=="--profile"){if(i+1>=argc)throw std::runtime_error("--profile requires a value");++i;}
            else if(a=="--no-vulns")o.includeVulnerabilityLookup=false;
            else if(a=="--no-tls")o.includeTlsAudit=false;
            else if(a=="--no-rewrite")o.includeRewriteAudit=false;
            else if(a=="--no-topology")o.includeTopologyAnalysis=false;
            else if(a=="--no-auth-analysis")o.includeAuthHardeningAnalysis=false;
            else if(a=="--no-parser")o.includeParserAudit=false;
            else if(a=="--no-rate")o.includeResilienceAudit=false;
            else if(a=="--parser")o.includeParserAudit=true;
            else if(a=="--rate")o.includeResilienceAudit=true;
            else if(a=="--extensions"){if(i+2>=argc)throw std::runtime_error("--extensions requires FIRST LAST");o.includeExtensionAudit=true;o.extensionFirst=static_cast<unsigned>(std::stoul(argv[++i]));o.extensionLast=static_cast<unsigned>(std::stoul(argv[++i]));}
            else if(a=="--user"){if(i+1>=argc)throw std::runtime_error("--user requires a value");o.usernameHint=argv[++i];}
            else if(a=="--report"){if(i+1>=argc)throw std::runtime_error("--report requires a file");reportPath=argv[++i];}
            else if(a=="--baseline-out"){if(i+1>=argc)throw std::runtime_error("--baseline-out requires a file");baselineOut=argv[++i];}
            else if(a=="--baseline-diff"){if(i+1>=argc)throw std::runtime_error("--baseline-diff requires a file");baselineDiff=argv[++i];}
            else throw std::runtime_error("unknown option: "+a);
        }
        auto r=AuditPipeline::run(o,[](unsigned p,unsigned total,const std::string&label){std::cerr<<"["<<p<<"/"<<total<<"] "<<label<<"\n";});const auto text=r.toText();std::cout<<text;if(!reportPath.empty()){writeText(reportPath,text);std::cerr<<"[saved] report: "<<reportPath<<"\n";}const auto snap=BaselineStore::fromAudit(r);if(!baselineOut.empty()){BaselineStore::save(baselineOut,snap);std::cerr<<"[saved] baseline: "<<baselineOut<<"\n";}if(!baselineDiff.empty()){auto before=BaselineStore::load(baselineDiff);auto diff=BaselineStore::diff(before,snap);std::cout<<"\n"<<diff.toText();}
        return r.highCount?2:0;
    }
    if(cmd=="pcap"){
        if(argc<3){usage();return 1;}std::string reportPath;for(int i=3;i<argc;++i){std::string a=argv[i];if(a=="--report"){if(i+1>=argc)throw std::runtime_error("--report requires a file");reportPath=argv[++i];}else throw std::runtime_error("unknown pcap option: "+a);}auto r=PcapAnalyzer::analyze(argv[2]);const auto text=r.toText();std::cout<<text;if(!reportPath.empty()){writeText(reportPath,text);std::cerr<<"[saved] PCAP report: "<<reportPath<<"\n";}return 0;
    }
    if(cmd=="baseline-show"){
        if(argc!=3){usage();return 1;}std::cout<<BaselineStore::load(argv[2]).toText();return 0;
    }
    if(cmd=="tls"){
        if(argc<3||argc>4){usage();return 1;}const auto port=argc==4?static_cast<std::uint16_t>(std::stoul(argv[3])):static_cast<std::uint16_t>(5061);std::cout<<TlsInspector::inspect(argv[2],port,5000).toText();return 0;
    }
    if(cmd=="fingerprint"||cmd=="intel"||cmd=="validate"){
        if(argc<3||argc>5){usage();return 1;}const auto port=argc>=4?static_cast<std::uint16_t>(std::stoul(argv[3])):static_cast<std::uint16_t>(5060);const auto transport=argc>=5?PbxAudit::transportFromString(argv[4]):AuditTransport::Udp;auto fp=AuditPipeline::fingerprintTarget(argv[2],port,transport,1800);std::cout<<fp.toText();if(cmd=="fingerprint")return 0;auto intel=AuditPipeline::vulnerabilityLookup(fp,15);std::cout<<"\n"<<intel;std::vector<AuditResponse> evidence;evidence.push_back(PbxAudit::serviceProbe(argv[2],port,transport,1200));evidence.push_back(PbxAudit::authenticationAudit(argv[2],"switchghost-validate",port,transport,1200));auto validation=AuditPipeline::validateApplicability(fp,intel,evidence);std::cout<<"\n"<<validation.toText();return 0;
    }
    if(cmd=="intel-product"){
        if(argc<3||argc>4){usage();return 1;}Fingerprint fp;fp.product=argv[2];fp.version=argc==4?argv[3]:"";fp.confidence="operator-supplied";std::cout<<fp.toText()<<"\n"<<AuditPipeline::vulnerabilityLookup(fp,15);return 0;
    }
    if(cmd=="extensions"){
        if(argc<5){usage();return 1;}const std::string host=argv[2];const unsigned first=static_cast<unsigned>(std::stoul(argv[3]));const unsigned last=static_cast<unsigned>(std::stoul(argv[4]));std::uint16_t port=5060;AuditTransport transport=AuditTransport::Udp;unsigned delay=250;std::string reportPath;int i=5;if(i<argc&&argv[i][0]!='-')port=static_cast<std::uint16_t>(std::stoul(argv[i++]));if(i<argc&&argv[i][0]!='-')transport=PbxAudit::transportFromString(argv[i++]);for(;i<argc;++i){std::string a=argv[i];if(a=="--delay"){if(i+1>=argc)throw std::runtime_error("--delay requires milliseconds");delay=static_cast<unsigned>(std::stoul(argv[++i]));}else if(a=="--report"){if(i+1>=argc)throw std::runtime_error("--report requires a file");reportPath=argv[++i];}else throw std::runtime_error("unknown extensions option: "+a);}auto entries=PbxAudit::extensionAudit(host,first,last,port,transport,delay,1200);auto text=extensionReport(host,port,transport,entries);std::cout<<text;if(!reportPath.empty()){writeText(reportPath,text);std::cerr<<"[saved] extension report: "<<reportPath<<"\n";}return 0;
    }
    if(cmd=="assault"){
        if(argc<3){usage();return 1;}AssaultOptions o;o.host=argv[2];std::string reportPath;int i=3;if(i<argc&&argv[i][0]!='-')o.port=static_cast<std::uint16_t>(std::stoul(argv[i++]));if(i<argc&&argv[i][0]!='-')o.transport=PbxAudit::transportFromString(argv[i++]);for(;i<argc;++i){const std::string a=argv[i];if(a=="--extensions"){if(i+2>=argc)throw std::runtime_error("--extensions requires FIRST LAST");o.includeExtensions=true;o.extensionFirst=static_cast<unsigned>(std::stoul(argv[++i]));o.extensionLast=static_cast<unsigned>(std::stoul(argv[++i]));}else if(a=="--user"){if(i+1>=argc)throw std::runtime_error("--user requires a value");o.usernameHint=argv[++i];}else if(a=="--no-intel")o.includePublicIntel=false;else if(a=="--no-state")o.includeStateMachine=false;else if(a=="--no-registrar")o.includeRegistrarCanary=false;else if(a=="--report"){if(i+1>=argc)throw std::runtime_error("--report requires a file");reportPath=argv[++i];}else throw std::runtime_error("unknown assault option: "+a);}auto r=ExploitEngine::run(o,[](unsigned p,unsigned total,const std::string&label){std::cerr<<"[assault "<<p<<"/"<<total<<"] "<<label<<"\n";});const auto text=r.toText();std::cout<<text;if(!reportPath.empty()){writeText(reportPath,text);std::cerr<<"[saved] assault report: "<<reportPath<<"\n";}return r.rating=="CRITICAL"||r.rating=="SEVERE"?2:0;
    }
    if(cmd=="lab"){
        if(argc<3){usage();return 1;}LabOptions o;o.host=argv[2];std::string reportPath;int i=3;
        if(i<argc&&argv[i][0]!='-')o.port=static_cast<std::uint16_t>(std::stoul(argv[i++]));
        if(i<argc&&argv[i][0]!='-')o.transport=PbxAudit::transportFromString(argv[i++]);
        for(;i<argc;++i){const std::string a=argv[i];
            if(a=="--lab-confirm")o.operatorConfirmed=true;
            else if(a=="--id"){if(i+1>=argc)throw std::runtime_error("--id requires CVE-* or EDB-*");o.requestedPublicId=argv[++i];}
            else if(a=="--allow"){if(i+1>=argc)throw std::runtime_error("--allow requires an exact private host/IP");o.exactAllowTargets.push_back(argv[++i]);}
            else if(a=="--evidence-dir"){if(i+1>=argc)throw std::runtime_error("--evidence-dir requires a directory");o.evidenceDir=argv[++i];}
            else if(a=="--report"){if(i+1>=argc)throw std::runtime_error("--report requires a file");reportPath=argv[++i];}
            else if(a=="--user"){if(i+1>=argc)throw std::runtime_error("--user requires a value");o.usernameHint=argv[++i];}
            else if(a=="--tls-port"){if(i+1>=argc)throw std::runtime_error("--tls-port requires a value");o.tlsPort=static_cast<std::uint16_t>(std::stoul(argv[++i]));}
            else if(a=="--pcap")o.capturePcap=true;
            else if(a=="--no-intel")o.includePublicIntel=false;
            else if(a=="--no-digest")o.includeDigest=false;
            else if(a=="--no-state")o.includeStateMachine=false;
            else if(a=="--no-registrar")o.includeRegistrar=false;
            else if(a=="--no-parser")o.includeParser=false;
            else if(a=="--no-rewrite")o.includeRewrite=false;
            else throw std::runtime_error("unknown lab option: "+a);
        }
        auto r=LabHarness::run(o,[](unsigned p,unsigned total,const std::string&label){std::cerr<<"[lab "<<p<<"/"<<total<<"] "<<label<<"\n";});const auto text=r.toText();std::cout<<text;if(!reportPath.empty()){writeText(reportPath,text);std::cerr<<"[saved] lab report: "<<reportPath<<"\n";}if(!r.evidencePath.empty())std::cerr<<"[sealed] evidence: "<<r.evidencePath<<"\n";return r.healthFuseTripped?4:0;
    }
    if(cmd=="register"||cmd=="unregister"){
        if(argc<6){usage();return 1;}SipCredentials c;c.domain=argv[2];c.registrar=argv[3];c.username=argv[4];c.password=argv[5];if(argc>6)c.port=static_cast<std::uint16_t>(std::stoul(argv[6]));if(argc>7)c.transport=PbxAudit::transportFromString(argv[7]);auto r=cmd=="register"?SipRegistrar::registerAccount(c):SipRegistrar::unregisterAccount(c);std::cout<<"SIP "<<cmd<<": "<<r.statusCode<<" "<<r.reason<<"\n"<<r.detail<<"\n";if(!r.realm.empty())std::cout<<"Realm: "<<r.realm<<" // algorithm: "<<r.algorithm<<"\n";return cmd=="register"?!r.registered:(r.statusCode<200||r.statusCode>=300);
    }
    usage();return 1;
}catch(const std::exception&e){std::cerr<<"switchghost: "<<e.what()<<"\n";return 3;}}
