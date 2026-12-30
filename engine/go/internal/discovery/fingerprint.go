package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

func (SystemServiceIdentifier) Identify(ctx context.Context,address string,port uint16,timeout time.Duration) ServiceObservation {
	observation:=ServiceObservation{Port:port,Transport:"tcp",Confidence:"none",Confirmed:false}
	ip,err:=netip.ParseAddr(address)
	if ctx==nil||err!=nil||ip.Zone()!=""||ip.Is4In6(){observation.Fingerprint="invalid target address or context";return observation}
	if validateProbeTimeout(timeout)!=nil||port==0{observation.Fingerprint="invalid service timeout or port";return observation}
	if isTLSServicePort(port) {
		if tlsResult:=inspectTLS(ctx,address,port,timeout);tlsResult!=nil {
			observation.Service=tlsServiceName(port)
			observation.Fingerprint="TLS handshake completed"
			observation.Confidence="high"
			observation.Confirmed=true
			observation.TLS=tlsResult
			return observation
		}
		observation.Fingerprint="TLS handshake not confirmed"
		return observation
	}
	return inspectPlainService(ctx,address,port,timeout)
}

func isTLSServicePort(port uint16)bool {
	switch port {case 443,465,636,853,993,995,8443,9443:return true}
	return false
}
func tlsServiceName(port uint16)string {
	switch port {case 443,8443,9443:return "https";case 465:return "smtps";case 636:return "ldaps";case 853:return "dot";case 993:return "imaps";case 995:return "pop3s"}
	return "tls"
}
func tlsVersionName(version uint16)string {
	switch version {case tls.VersionTLS10:return "TLS 1.0";case tls.VersionTLS11:return "TLS 1.1";case tls.VersionTLS12:return "TLS 1.2";case tls.VersionTLS13:return "TLS 1.3"}
	return fmt.Sprintf("unknown (0x%04x)",version)
}
func inspectTLS(ctx context.Context,address string,port uint16,timeout time.Duration)*TLSObservation {
	if ctx==nil||port==0||validateProbeTimeout(timeout)!=nil{return nil}
	ip,parseErr:=netip.ParseAddr(address);if parseErr!=nil||ip.Zone()!=""||ip.Is4In6(){return nil}
	dialer:=net.Dialer{Timeout:timeout}
	connection,err:=dialer.DialContext(ctx,"tcp",net.JoinHostPort(ip.String(),strconv.Itoa(int(port))))
	if err!=nil{return nil}
	defer connection.Close()
	deadline:=time.Now().Add(timeout)
	if ctxDeadline,ok:=ctx.Deadline();ok&&ctxDeadline.Before(deadline){deadline=ctxDeadline}
	_ = connection.SetDeadline(deadline)
	// This handshake collects endpoint evidence; certificate trust is verified explicitly below.
	client:=tls.Client(connection,&tls.Config{ServerName:ip.String(),MinVersion:tls.VersionTLS10,InsecureSkipVerify:true})
	if err:=client.HandshakeContext(ctx);err!=nil{return nil}
	state:=client.ConnectionState()
	result:=&TLSObservation{Version:tlsVersionName(state.Version),CipherSuite:tls.CipherSuiteName(state.CipherSuite),ServerName:state.ServerName,Findings:[]string{}}
	if state.Version==tls.VersionTLS10||state.Version==tls.VersionTLS11 {result.Findings=append(result.Findings,"legacy_tls_version")}
	cipher:=strings.ToUpper(result.CipherSuite)
	for _,weak:=range []string{"RC4","3DES","DES-CBC","NULL","EXPORT","MD5"} {if strings.Contains(cipher,weak){result.Findings=append(result.Findings,"weak_cipher_suite");break}}
	if len(state.PeerCertificates)==0 {result.VerificationError="peer did not provide a certificate";result.Findings=append(result.Findings,"certificate_missing");return result}
	leaf:=state.PeerCertificates[0]
	result.CertificateSubject=leaf.Subject.String()
	result.CertificateIssuer=leaf.Issuer.String()
	result.NotBefore=leaf.NotBefore.UTC()
	result.NotAfter=leaf.NotAfter.UTC()
	result.SANCount=len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs)
	now:=time.Now()
	if now.Before(leaf.NotBefore){result.Findings=append(result.Findings,"certificate_not_yet_valid")}
	if now.After(leaf.NotAfter){result.Findings=append(result.Findings,"certificate_expired")}
	if result.SANCount==0{result.Findings=append(result.Findings,"certificate_missing_san")}
	roots,rootErr:=x509.SystemCertPool()
	if rootErr!=nil||roots==nil {roots=x509.NewCertPool()}
	intermediates:=x509.NewCertPool()
	for _,certificate:=range state.PeerCertificates[1:] {intermediates.AddCert(certificate)}
	_,verifyErr:=leaf.Verify(x509.VerifyOptions{Roots:roots,Intermediates:intermediates,DNSName:address,CurrentTime:now})
	if verifyErr!=nil {result.VerificationError=verifyErr.Error();result.Findings=append(result.Findings,"certificate_chain_untrusted")} else {result.ChainVerified=true}
	return result
}

func inspectPlainService(ctx context.Context,address string,port uint16,timeout time.Duration)ServiceObservation {
	result:=ServiceObservation{Port:port,Transport:"tcp",Confidence:"none"}
	if ctx==nil||port==0||validateProbeTimeout(timeout)!=nil{result.Fingerprint="invalid service identification context or timeout";return result}
	ip,parseErr:=netip.ParseAddr(address);if parseErr!=nil||ip.Zone()!=""||ip.Is4In6(){result.Fingerprint="invalid target address";return result}
	dialer:=net.Dialer{Timeout:timeout}
	connection,err:=dialer.DialContext(ctx,"tcp",net.JoinHostPort(ip.String(),strconv.Itoa(int(port))))
	if err!=nil {result.Fingerprint="service identification connection failed";return result}
	defer connection.Close()
	deadline:=time.Now().Add(timeout)
	if ctxDeadline,ok:=ctx.Deadline();ok&&ctxDeadline.Before(deadline){deadline=ctxDeadline}
	_ = connection.SetDeadline(deadline)
	switch port {
	case 80,8000,8080,8888:
		_,_ = connection.Write([]byte("HEAD / HTTP/1.0\r\nHost: "+address+"\r\nConnection: close\r\n\r\n"))
	case 22,21,25,110,143,587:
		// These protocols normally send a greeting without a client payload.
	default:
		// Unknown ports are read-only: never send a protocol payload based only on the port number.
	}
	reader:=bufio.NewReaderSize(connection,maxHeaderLineBytes)
	rawLine,readErr:=readBoundedLine(reader,maxProtocolLineBytes)
	if readErr!=nil {result.Fingerprint="no valid protocol banner received";return result}
	line:=strings.TrimSpace(strings.TrimRight(string(rawLine),"\r"))
	if (strings.HasPrefix(line,"SSH-1.")||strings.HasPrefix(line,"SSH-2."))&&strings.Contains(line[4:],"-") {
		result.Service="ssh";result.Fingerprint=line;result.Confidence="high";result.Confirmed=true;return result
	}
	if status,ok:=parseHTTPStatusLine(line);ok {
		result.Service="http";result.Fingerprint=fmt.Sprintf("HTTP response %d",status)
		if statusText:=http.StatusText(status);statusText!="" {result.Fingerprint=fmt.Sprintf("HTTP %s (%d)",statusText,status)}
		result.Confidence="high";result.Confirmed=true
		if server:=readHeaderValue(reader,"Server");server!="" {result.Fingerprint+="; Server: "+sanitizeBanner(server)}
		return result
	}
	if (strings.HasPrefix(line,"220 ")||strings.HasPrefix(line,"220-"))&&(port==21||port==25||port==587) {result.Service=map[uint16]string{21:"ftp",25:"smtp",587:"submission"}[port];result.Fingerprint=sanitizeBanner(line);result.Confidence="high";result.Confirmed=true;return result}
	if strings.HasPrefix(line,"+OK ")&&port==110 {result.Service="pop3";result.Fingerprint=sanitizeBanner(line);result.Confidence="high";result.Confirmed=true;return result}
	if strings.HasPrefix(strings.ToUpper(line),"* OK ")&&port==143 {result.Service="imap";result.Fingerprint=sanitizeBanner(line);result.Confidence="high";result.Confirmed=true;return result}
	result.Fingerprint="unrecognized protocol response"
	return result
}

const (
 maxProtocolLineBytes = 1024
 maxHeaderLineBytes = 2048
 maxHeaderBlockBytes = 16 << 10
 maxHeaderLines = 64
)

func parseHTTPStatusLine(line string)(int,bool){
 parts:=strings.Fields(line)
 if len(parts)<2{return 0,false}
 switch parts[0]{case "HTTP/1.0","HTTP/1.1","HTTP/2","HTTP/3":default:return 0,false}
 if len(parts[1])!=3{return 0,false}
 for _,digit:=range parts[1]{if digit<'0'||digit>'9'{return 0,false}}
 status,err:=strconv.Atoi(parts[1])
 return status,err==nil&&status>=100&&status<=599
}

// readBoundedLine never accumulates more than limit bytes, even when a peer
// streams a protocol banner without a newline.
func readBoundedLine(reader *bufio.Reader,limit int)([]byte,error){
 if reader==nil||limit<1{return nil,fmt.Errorf("invalid bounded-line reader or limit")}
 line:=make([]byte,0,min(limit,256))
 for{
  fragment,err:=reader.ReadSlice('\n')
  if len(line)+len(fragment)>limit{return nil,fmt.Errorf("protocol line exceeds %d bytes",limit)}
  line=append(line,fragment...)
  if err==bufio.ErrBufferFull{continue}
  if err!=nil{return nil,err}
  return line,nil
 }
}

func readHeaderValue(reader *bufio.Reader,name string)string{
 totalBytes:=0
 for lineNumber:=0;lineNumber<maxHeaderLines;lineNumber++{
  line,err:=readBoundedLine(reader,maxHeaderLineBytes)
  if err!=nil{return ""}
  totalBytes+=len(line)
  if totalBytes>maxHeaderBlockBytes{return ""}
  if string(line)=="\r\n"||string(line)=="\n"{return ""}
  key,value,ok:=strings.Cut(strings.TrimSpace(string(line)),":")
  if ok&&strings.EqualFold(key,name){return strings.TrimSpace(value)}
 }
 return ""
}
func sanitizeBanner(value string)string {
	value=strings.Map(func(r rune)rune{if r<' '||r==127{return ' '};return r},value)
	value=strings.TrimSpace(value)
	if len(value)>256 {value=value[:256]}
	return value
}
