package discovery

import (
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
