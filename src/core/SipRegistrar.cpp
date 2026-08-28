#include "switchghost/SipRegistrar.h"
#include <openssl/evp.h>
#include <array>
#include <chrono>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <map>
#include <random>
#include <sstream>
#include <stdexcept>
#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace switchghost {
namespace {
std::string lower(std::string s){for(char&c:s)c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));return s;}
std::string trim(std::string s){while(!s.empty()&&std::isspace(static_cast<unsigned char>(s.front())))s.erase(s.begin());while(!s.empty()&&std::isspace(static_cast<unsigned char>(s.back())))s.pop_back();return s;}
std::string token(std::size_t n=12){static thread_local std::mt19937_64 r{std::random_device{}()};static const char a[]="abcdefghijklmnopqrstuvwxyz0123456789";std::string s;while(s.size()<n)s+=a[r()%(sizeof(a)-1)];return s;}
std::map<std::string,std::string> parseHeaders(const std::string&raw){std::map<std::string,std::string> h;std::istringstream in(raw);std::string line;std::getline(in,line);while(std::getline(in,line)){if(!line.empty()&&line.back()=='\r')line.pop_back();if(line.empty())break;auto p=line.find(':');if(p==std::string::npos)continue;auto k=lower(trim(line.substr(0,p))),v=trim(line.substr(p+1));if(auto i=h.find(k);i!=h.end())i->second+=" , "+v;else h.emplace(std::move(k),std::move(v));}return h;}
std::string param(const std::string&challenge,const std::string&key){auto c=challenge;auto p=lower(c).find("digest");if(p!=std::string::npos)c=c.substr(p+6);std::size_t i=0;while(i<c.size()){while(i<c.size()&&(std::isspace(static_cast<unsigned char>(c[i]))||c[i]==','))++i;auto eq=c.find('=',i);if(eq==std::string::npos)break;auto k=lower(trim(c.substr(i,eq-i)));std::size_t v=eq+1;while(v<c.size()&&std::isspace(static_cast<unsigned char>(c[v])))++v;std::string out;if(v<c.size()&&c[v]=='"'){auto e=c.find('"',v+1);out=c.substr(v+1,e==std::string::npos?std::string::npos:e-v-1);i=e==std::string::npos?c.size():e+1;}else{auto e=c.find(',',v);out=trim(c.substr(v,e==std::string::npos?std::string::npos:e-v));i=e==std::string::npos?c.size():e+1;}if(k==lower(key))return out;}return{};}
std::string digestHex(const std::string&algorithm,const std::string&input){const EVP_MD*md=nullptr;auto a=lower(algorithm);if(a.empty()||a=="md5"||a=="md5-sess")md=EVP_md5();else if(a=="sha-256"||a=="sha-256-sess")md=EVP_sha256();else throw std::runtime_error("unsupported SIP Digest algorithm: "+algorithm);EVP_MD_CTX*ctx=EVP_MD_CTX_new();if(!ctx)throw std::runtime_error("EVP_MD_CTX_new failed");unsigned char out[EVP_MAX_MD_SIZE];unsigned n=0;if(EVP_DigestInit_ex(ctx,md,nullptr)!=1||EVP_DigestUpdate(ctx,input.data(),input.size())!=1||EVP_DigestFinal_ex(ctx,out,&n)!=1){EVP_MD_CTX_free(ctx);throw std::runtime_error("digest calculation failed");}EVP_MD_CTX_free(ctx);std::ostringstream s;s<<std::hex<<std::setfill('0');for(unsigned i=0;i<n;++i)s<<std::setw(2)<<static_cast<unsigned>(out[i]);return s.str();}

#ifndef _WIN32
struct Addrs{addrinfo*p{};~Addrs(){if(p)freeaddrinfo(p);}};
Addrs resolve(const std::string&host,std::uint16_t port,int st){addrinfo hints{};hints.ai_family=AF_UNSPEC;hints.ai_socktype=st;hints.ai_protocol=st==SOCK_DGRAM?IPPROTO_UDP:IPPROTO_TCP;Addrs a;auto ps=std::to_string(port);int rc=getaddrinfo(host.c_str(),ps.c_str(),&hints,&a.p);if(rc)throw std::runtime_error(std::string("resolve failed: ")+gai_strerror(rc));return a;}
bool connectTimed(int fd,const sockaddr*sa,socklen_t len,unsigned timeoutMs){int old=fcntl(fd,F_GETFL,0);fcntl(fd,F_SETFL,old|O_NONBLOCK);int rc=connect(fd,sa,len);if(rc==0){fcntl(fd,F_SETFL,old);return true;}if(errno!=EINPROGRESS){fcntl(fd,F_SETFL,old);return false;}fd_set wf;FD_ZERO(&wf);FD_SET(fd,&wf);timeval tv{static_cast<long>(timeoutMs/1000),static_cast<long>((timeoutMs%1000)*1000)};rc=select(fd+1,nullptr,&wf,nullptr,&tv);int err=1;socklen_t el=sizeof(err);if(rc>0)getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&el);fcntl(fd,F_SETFL,old);return rc>0&&err==0;}
std::string transact(const std::string&host,std::uint16_t port,AuditTransport tr,const std::string&req,unsigned timeoutMs,double&latency){int st=tr==AuditTransport::Udp?SOCK_DGRAM:SOCK_STREAM;auto as=resolve(host,port,st);std::string last="no usable address";for(auto*ai=as.p;ai;ai=ai->ai_next){int fd=socket(ai->ai_family,ai->ai_socktype,ai->ai_protocol);if(fd<0)continue;timeval tv{static_cast<long>(timeoutMs/1000),static_cast<long>((timeoutMs%1000)*1000)};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));auto start=std::chrono::steady_clock::now();ssize_t n=-1;if(tr==AuditTransport::Udp)n=sendto(fd,req.data(),req.size(),0,ai->ai_addr,static_cast<socklen_t>(ai->ai_addrlen));else if(connectTimed(fd,ai->ai_addr,static_cast<socklen_t>(ai->ai_addrlen),timeoutMs))n=send(fd,req.data(),req.size(),0);if(n<0){last=strerror(errno);close(fd);continue;}std::array<char,65536>b{};std::string raw;for(;;){n=recv(fd,b.data(),b.size(),0);if(n>0){raw.append(b.data(),static_cast<size_t>(n));if(tr==AuditTransport::Udp||raw.find("\r\n\r\n")!=std::string::npos)break;}else break;}latency=std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now()-start).count();close(fd);if(!raw.empty())return raw;last="no SIP response";}throw std::runtime_error(last);}
#else
std::string transact(const std::string&,std::uint16_t,AuditTransport,const std::string&,unsigned,double&){throw std::runtime_error("optional SIP registration is currently implemented for Unix builds");}
#endif

struct Parsed{int code{};std::string reason;std::map<std::string,std::string> headers;};
Parsed parse(const std::string&raw){Parsed p;std::istringstream in(raw);std::string first;std::getline(in,first);if(!first.empty()&&first.back()=='\r')first.pop_back();std::istringstream f(first);std::string proto;f>>proto>>p.code;std::getline(f,p.reason);p.reason=trim(p.reason);p.headers=parseHeaders(raw);return p;}
struct RegContext {
    std::string callId{token(16)+"@switchghost"};
    std::string fromTag{"sg-"+token(8)};
};
std::string request(const SipCredentials&c,const RegContext&ctx,unsigned cseq,int expires,const std::string&authHeader={}){
    const std::string host=c.domain.empty()?c.registrar:c.domain;
    const std::string branch="z9hG4bK-sg-"+token();
    std::ostringstream s;
    s<<"REGISTER sip:"<<host<<" SIP/2.0\r\n"
     <<"Via: SIP/2.0/"<<(c.transport==AuditTransport::Udp?"UDP":"TCP")<<" 0.0.0.0:5060;branch="<<branch<<";rport\r\n"
     <<"Max-Forwards: 70\r\n"
     <<"From: \""<<(c.displayName.empty()?c.username:c.displayName)<<"\" <sip:"<<c.username<<"@"<<host<<">;tag="<<ctx.fromTag<<"\r\n"
     <<"To: <sip:"<<c.username<<"@"<<host<<">\r\n"
     <<"Call-ID: "<<ctx.callId<<"\r\n"
     <<"CSeq: "<<cseq<<" REGISTER\r\n"
     <<"Contact: <sip:"<<c.username<<"@0.0.0.0>;expires="<<expires<<"\r\n"
     <<"Expires: "<<expires<<"\r\n"
     <<"User-Agent: SwitchGhost/0.6.0\r\n";
    if(!authHeader.empty())s<<authHeader<<"\r\n";
    s<<"Content-Length: 0\r\n\r\n";
    return s.str();
}
RegistrationResult perform(const SipCredentials&c,int expires,unsigned timeoutMs){if(c.username.empty()||c.password.empty())throw std::runtime_error("username and password are required for SIP login");std::string host=c.registrar.empty()?c.domain:c.registrar;if(host.rfind("sip:",0)==0)host=host.substr(4);auto colon=host.rfind(':');std::uint16_t port=c.port;if(colon!=std::string::npos&&host.find(':')==colon){try{port=static_cast<std::uint16_t>(std::stoul(host.substr(colon+1)));host=host.substr(0,colon);}catch(...){}}if(host.empty())throw std::runtime_error("registrar/domain is required for SIP login");RegContext ctx;double lat=0;auto raw=transact(host,port,c.transport,request(c,ctx,1,expires),timeoutMs,lat);auto first=parse(raw);RegistrationResult rr;rr.statusCode=first.code;rr.reason=first.reason;rr.latencyMs=lat;if(auto i=first.headers.find("server");i!=first.headers.end())rr.server=i->second;if(first.code>=200&&first.code<300){rr.registered=expires>0;rr.detail="Registration accepted without a Digest challenge.";return rr;}if(first.code!=401&&first.code!=407){rr.detail="Registrar did not issue a standard Digest challenge.";return rr;}auto hname=first.code==407?"proxy-authenticate":"www-authenticate";auto it=first.headers.find(hname);if(it==first.headers.end())throw std::runtime_error("Digest challenge header missing");const auto challenge=it->second;const auto realm=param(challenge,"realm"),nonce=param(challenge,"nonce"),opaque=param(challenge,"opaque"),qopRaw=param(challenge,"qop");std::string alg=param(challenge,"algorithm");if(alg.empty())alg="MD5";if(realm.empty()||nonce.empty())throw std::runtime_error("Digest challenge missing realm or nonce");rr.realm=realm;rr.algorithm=alg;const std::string authUser=c.authId.empty()?c.username:c.authId;const std::string uri="sip:"+(c.domain.empty()?host:c.domain);std::string nc="00000001",cnonce=token(16);const bool sess=lower(alg).find("-sess")!=std::string::npos;std::string baseAlg=alg;if(sess)baseAlg=alg.substr(0,alg.size()-5);auto ha1=digestHex(baseAlg,authUser+":"+realm+":"+c.password);if(sess)ha1=digestHex(baseAlg,ha1+":"+nonce+":"+cnonce);auto ha2=digestHex(baseAlg,"REGISTER:"+uri);std::string qop;auto ql=lower(qopRaw);if(ql.find("auth")!=std::string::npos)qop="auth";std::string response;if(!qop.empty())response=digestHex(baseAlg,ha1+":"+nonce+":"+nc+":"+cnonce+":"+qop+":"+ha2);else response=digestHex(baseAlg,ha1+":"+nonce+":"+ha2);std::ostringstream a;a<<(first.code==407?"Proxy-Authorization: Digest ":"Authorization: Digest ")<<"username=\""<<authUser<<"\", realm=\""<<realm<<"\", nonce=\""<<nonce<<"\", uri=\""<<uri<<"\", response=\""<<response<<"\", algorithm="<<alg;if(!opaque.empty())a<<", opaque=\""<<opaque<<"\"";if(!qop.empty())a<<", qop="<<qop<<", nc="<<nc<<", cnonce=\""<<cnonce<<"\"";double lat2=0;raw=transact(host,port,c.transport,request(c,ctx,2,expires,a.str()),timeoutMs,lat2);auto second=parse(raw);rr.statusCode=second.code;rr.reason=second.reason;rr.latencyMs+=lat2;if(auto i=second.headers.find("server");i!=second.headers.end())rr.server=i->second;rr.registered=second.code>=200&&second.code<300&&expires>0;rr.detail=second.code>=200&&second.code<300?(expires>0?"Digest-authenticated registration accepted.":"Digest-authenticated unregister accepted."):"Authenticated REGISTER was not accepted.";return rr;}
}

RegistrationResult SipRegistrar::registerAccount(const SipCredentials&c,unsigned timeoutMs){return perform(c,300,timeoutMs);}RegistrationResult SipRegistrar::unregisterAccount(const SipCredentials&c,unsigned timeoutMs){return perform(c,0,timeoutMs);}

} // namespace switchghost
