package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSystemServiceIdentifierConfirmsHTTPFromResponse(t *testing.T) {
	listener,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil{t.Fatal(err)}
	defer listener.Close()
	go func(){
		connection,acceptErr:=listener.Accept()
		if acceptErr!=nil{return}
		defer connection.Close()
		_,_=connection.Write([]byte("HTTP/1.1 200 OK\r\nServer: test-appliance/1.2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}()
	_,rawPort,err:=net.SplitHostPort(listener.Addr().String())
	if err!=nil{t.Fatal(err)}
	port,err:=strconv.Atoi(rawPort)
	if err!=nil{t.Fatal(err)}
	observation:= (SystemServiceIdentifier{}).Identify(context.Background(),"127.0.0.1",uint16(port),time.Second)
	if !observation.Confirmed||observation.Service!="http"{t.Fatalf("HTTP not confirmed: %+v",observation)}
	if !strings.Contains(observation.Fingerprint,"200")||!strings.Contains(observation.Fingerprint,"test-appliance/1.2"){t.Fatalf("HTTP fingerprint missing response details: %+v",observation)}
}

func TestSystemServiceIdentifierConfirmsSSHBanner(t *testing.T) {
	listener,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil{t.Fatal(err)}
	defer listener.Close()
	go func(){
		connection,acceptErr:=listener.Accept()
		if acceptErr!=nil{return}
		defer connection.Close()
		_,_=connection.Write([]byte("SSH-2.0-OpenSSH_9.8\r\n"))
	}()
	_,rawPort,_:=net.SplitHostPort(listener.Addr().String())
	port,_:=strconv.Atoi(rawPort)
	observation:=(SystemServiceIdentifier{}).Identify(context.Background(),"127.0.0.1",uint16(port),time.Second)
	if !observation.Confirmed||observation.Service!="ssh"||!strings.Contains(observation.Fingerprint,"OpenSSH_9.8"){t.Fatalf("SSH banner not confirmed: %+v",observation)}
}

func TestSystemServiceIdentifierSeparatesTLSHandshakeFromCertificateTrust(t *testing.T) {
	server:=httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter,*http.Request){}))
	server.TLS=&tls.Config{MinVersion:tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	_,rawPort,err:=net.SplitHostPort(strings.TrimPrefix(server.URL,"https://"))
	if err!=nil{t.Fatal(err)}
	port,err:=strconv.Atoi(rawPort)
	if err!=nil{t.Fatal(err)}
	tlsInfo:=inspectTLS(context.Background(),"127.0.0.1",uint16(port),2*time.Second)
	if tlsInfo==nil{t.Fatal("TLS handshake was not recognized")}
	if tlsInfo.Version==""||tlsInfo.CipherSuite==""||tlsInfo.CertificateSubject==""{t.Fatalf("TLS metadata missing: %+v",tlsInfo)}
	if tlsInfo.ChainVerified{t.Fatal("self-signed test certificate unexpectedly trusted")}
	if tlsInfo.VerificationError==""{t.Fatal("untrusted certificate must carry a verification reason")}
 foundUntrusted:=false
 for _,finding:=range tlsInfo.Findings{if finding=="certificate_chain_untrusted"{foundUntrusted=true}}
 if !foundUntrusted{t.Fatalf("certificate validation finding missing: %+v",tlsInfo.Findings)}
	if tlsServiceName(443)!="https"{t.Fatal("HTTPS service mapping failed")}
}

func TestUnknownTCPPortIsNotGuessedAsAService(t *testing.T) {
	listener,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil{t.Fatal(err)}
	defer listener.Close()
	go func(){connection,acceptErr:=listener.Accept();if acceptErr==nil{defer connection.Close();_,_=connection.Write([]byte("not-a-known-protocol\r\n"))}}()
	_,rawPort,_:=net.SplitHostPort(listener.Addr().String())
	port,_:=strconv.Atoi(rawPort)
	observation:=(SystemServiceIdentifier{}).Identify(context.Background(),"127.0.0.1",uint16(port),time.Second)
	if observation.Confirmed||observation.Service!=""{t.Fatalf("unknown protocol was guessed: %+v",observation)}
}

func TestBoundedProtocolParsingRejectsOversizedAndMalformedResponses(t *testing.T) {
	oversized := strings.Repeat("A", 1<<20) + "\n"
	reader := bufio.NewReader(strings.NewReader(oversized))
	if _, err := readBoundedLine(reader, maxProtocolLineBytes); err == nil { t.Fatal("oversized banner accepted") }
	for _, line := range []string{"HTTP/1.1 200000 OK", "HTTP/1.1 20x OK", "HTTP/9.9 200 OK", "HTTP/1.1 099 invalid"} {
		if _, ok := parseHTTPStatusLine(line); ok { t.Fatalf("malformed HTTP status line accepted: %q", line) }
	}
	if status, ok := parseHTTPStatusLine("HTTP/1.1 204 No Content"); !ok || status != 204 { t.Fatalf("valid HTTP status rejected: %d %v", status, ok) }
}

func TestHeaderParsingHasAggregateByteBound(t *testing.T) {
	headers := strings.Repeat("X-Fill: "+strings.Repeat("a", 200)+"\r\n", 100) + "Server: should-not-be-read\r\n\r\n"
	reader := bufio.NewReader(strings.NewReader(headers))
	if got := readHeaderValue(reader, "Server"); got != "" { t.Fatalf("header parser exceeded aggregate bound: %q", got) }
}

func TestMalformedHTTPBannerIsNotConfirmedAsHTTP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer listener.Close()
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil { return }
		defer connection.Close()
		_, _ = connection.Write([]byte("HTTP/1.1 200000 OK\r\n\r\n"))
	}()
	_, rawPort, err := net.SplitHostPort(listener.Addr().String())
	if err != nil { t.Fatal(err) }
	port, err := strconv.Atoi(rawPort)
	if err != nil { t.Fatal(err) }
	observation := (SystemServiceIdentifier{}).Identify(context.Background(), "127.0.0.1", uint16(port), time.Second)
	if observation.Confirmed || observation.Service != "" { t.Fatalf("malformed HTTP confirmed: %+v", observation) }
}
