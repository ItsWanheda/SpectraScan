package discovery

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func validApproval() AuthorizationFile {
	return AuthorizationFile{Authorized:true,AuthorizedBy:"Network Team",Ticket:"CHANGE-42",Purpose:"Approved lab inventory",ExpiresAt:time.Date(2035,1,1,0,0,0,0,time.UTC),Networks:[]string{"192.0.2.0/24","2001:db8:1::/120"}}
}
func TestExpandAuthorizedScopeAndExcludeIPv4NetworkBroadcast(t *testing.T) {
	scopes,targets,err:=ExpandAuthorizedScope(validApproval(),[]string{"192.0.2.0/29"},20,time.Date(2030,1,1,0,0,0,0,time.UTC))
	if err!=nil{t.Fatal(err)}
	if len(scopes)!=1||scopes[0]!="192.0.2.0/29"{t.Fatalf("scopes=%v",scopes)}
	if len(targets)!=6||targets[0]!="192.0.2.1"||targets[5]!="192.0.2.6"{t.Fatalf("targets=%v",targets)}
}
func TestIPv6PointToPointPrefixIncludesBothAddresses(t *testing.T) {
	_, targets, err := ExpandAuthorizedScope(validApproval(), []string{"2001:db8:1::/127"}, 2,
		time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil { t.Fatal(err) }
	if len(targets) != 2 || targets[0] != "2001:db8:1::" || targets[1] != "2001:db8:1::1" {
		t.Fatalf("IPv6 /127 targets=%v, want both point-to-point addresses", targets)
	}
}

func TestRejectScopeOutsideApproval(t *testing.T) {
	_,_,err:=ExpandAuthorizedScope(validApproval(),[]string{"192.0.3.0/24"},4096,time.Date(2030,1,1,0,0,0,0,time.UTC))
	if err==nil{t.Fatal("out-of-scope target was accepted")}
}
func TestRejectExpiredOrMissingApproval(t *testing.T) {
	approval:=validApproval()
	if err:=approval.Validate(time.Date(2040,1,1,0,0,0,0,time.UTC));err==nil{t.Fatal("expired approval accepted")}
	approval.Authorized=false
	if err:=approval.Validate(time.Date(2030,1,1,0,0,0,0,time.UTC));err==nil{t.Fatal("unapproved record accepted")}
}
func TestExpansionLimitStopsLargeCIDRs(t *testing.T) {
	approval:=validApproval();approval.Networks=[]string{"192.0.0.0/16"}
	_,_,err:=ExpandAuthorizedScope(approval,[]string{"192.0.0.0/16"},4096,time.Date(2030,1,1,0,0,0,0,time.UTC))
	if err==nil{t.Fatal("large scope exceeded configured limit without rejection")}
}

func TestLoadAuthorizationRejectsDuplicateSecurityFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorization.json")
	data := `{"authorized":false,"authorized":true,"authorized_by":"team","ticket":"CHANGE-1","purpose":"lab","expires_at":"2035-01-01T00:00:00Z","networks":["192.0.2.1"]}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil { t.Fatal(err) }
	if _, err := LoadAuthorization(path, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil { t.Fatal("duplicate authorization key was accepted") }
}
