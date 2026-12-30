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
	if err!=nil||ip.Zone()!=""||ip.Is4In6(){observation.Fingerprint="invalid target address";return observation}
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
	dialer:=net.Dialer{Timeout:timeout}
	connection,err:=dialer.DialContext(ctx,"tcp",net.JoinHostPort(address,strconv.Itoa(int(port))))
	if err!=nil{return nil}
	defer connection.Close()
	deadline:=time.Now().Add(timeout)
	if ctxDeadline,ok:=ctx.Deadline();ok&&ctxDeadline.Before(deadline){deadline=ctxDeadline}
	_ = connection.SetDeadline(deadline)
	client:=tls.Client(connection,&tls.Config{ServerName:address,MinVersion:tls.VersionTLS10,InsecureSkipVerify:true})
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
	dialer:=net.Dialer{Timeout:timeout}
	connection,err:=dialer.DialContext(ctx,"tcp",net.JoinHostPort(address,strconv.Itoa(int(port))))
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
	reader:=bufio.NewReaderSize(connection,2048)
	line,readErr:=reader.ReadString('\n')
	if readErr!=nil||len(line)>1024 {result.Fingerprint="no valid protocol banner received";return result}
	line=strings.TrimSpace(strings.TrimRight(line,"\r"))
	if strings.HasPrefix(line,"SSH-") {
		result.Service="ssh";result.Fingerprint=line;result.Confidence="high";result.Confirmed=true;return result
	}
	if strings.HasPrefix(line,"HTTP/") {
		parts:=strings.Fields(line)
		if len(parts)>=2 {
			result.Service="http";result.Fingerprint="HTTP response "+parts[1];result.Confidence="high";result.Confirmed=true
			if status,err:=strconv.Atoi(parts[1]);err==nil&&status>=100&&status<=599 {result.Fingerprint="HTTP "+http.StatusText(status)+" ("+parts[1]+")"}
			if server:=readHeaderValue(reader,"Server");server!="" {result.Fingerprint+="; Server: "+sanitizeBanner(server)}
			return result
		}
	}
	if len(line)>=4&&line[:3]=="220"&&(port==21||port==25||port==587) {result.Service=map[uint16]string{21:"ftp",25:"smtp",587:"submission"}[port];result.Fingerprint=sanitizeBanner(line);result.Confidence="high";result.Confirmed=true;return result}
	if len(line)>=4&&line[:3]=="+"&&port==110 {result.Service="pop3";result.Fingerprint=sanitizeBanner(line);result.Confidence="high";result.Confirmed=true;return result}
	if strings.HasPrefix(strings.ToUpper(line),"* OK")&&port==143 {result.Service="imap";result.Fingerprint=sanitizeBanner(line);result.Confidence="high";result.Confirmed=true;return result}
	result.Fingerprint="unrecognized protocol response"
	return result
}

func readHeaderValue(reader *bufio.Reader,name string)string {
	for i:=0;i<64;i++ {
		line,err:=reader.ReadString('\n')
		if err!=nil||line=="\r\n"||line=="\n"{return ""}
		if len(line)>2048{return ""}
		key,value,ok:=strings.Cut(strings.TrimSpace(line),":")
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
