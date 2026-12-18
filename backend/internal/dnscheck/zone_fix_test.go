package dnscheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libdns/libdns"
	"go.uber.org/zap"
)

type zoneListerProvider struct {
	zones       []libdns.Zone
	appendZone  string
	deleteZone  string
	appendCalls int
	deleteCalls int
	existing    []libdns.Record
	deleted     []libdns.Record
}

func (p *zoneListerProvider) ListZones(context.Context) ([]libdns.Zone, error) {
	return p.zones, nil
}

func (p *zoneListerProvider) AppendRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.appendZone = zone
	p.appendCalls++
	return recs, nil
}

func (p *zoneListerProvider) GetRecords(context.Context, string) ([]libdns.Record, error) {
	return p.existing, nil
}

func (p *zoneListerProvider) DeleteRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.deleteZone = zone
	p.deleteCalls++
	p.deleted = append(p.deleted, recs...)
	return recs, nil
}

func TestRemoveStaleTXTPreservesConcurrentActiveValues(t *testing.T) {
	old := libdns.RR{Type: "TXT", Name: "_acme-challenge.h", Data: "old-token"}
	active := libdns.RR{Type: "TXT", Name: "_acme-challenge.h", Data: "active-token"}
	other := libdns.RR{Type: "TXT", Name: "unrelated", Data: "keep-me"}
	p := &zoneListerProvider{existing: []libdns.Record{old, active, other}}
	c := &Checked{inner: p, logger: zap.NewNop()}
	c.markActiveTXT("_acme-challenge.h.996vip.xyz.", "active-token")
	desired := []libdns.Record{libdns.RR{Type: "TXT", Name: "_acme-challenge.h", Data: "new-token"}}
	if err := c.removeStaleTXT(context.Background(), "996vip.xyz.", desired); err != nil {
		t.Fatal(err)
	}
	if len(p.deleted) != 1 || p.deleted[0].RR().Data != "old-token" {
		t.Fatalf("deleted records = %#v, want only old-token", p.deleted)
	}
}

func TestDoHResponseAcceptsQuotedTXT(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"type":16,"data":"\"new-token\""}]}`))
	}))
	defer srv.Close()
	ok, err := dohHasTXT(context.Background(), srv.Client(), srv.URL, "_acme-challenge.h.996vip.xyz.", "new-token")
	if err != nil || !ok {
		t.Fatalf("dohHasTXT = %v, %v; want true, nil", ok, err)
	}
}

func TestCanonicalZoneRepairsPublicSuffixFallback(t *testing.T) {
	p := &zoneListerProvider{zones: []libdns.Zone{{Name: "."}, {Name: "other.example."}, {Name: "996vip.xyz."}}}
	c := &Checked{inner: p, logger: zap.NewNop()}
	input := []libdns.Record{libdns.RR{Type: "TXT", Name: "_acme-challenge.h.996vip", Data: "token"}}

	zone, records, err := c.canonicalZone(context.Background(), "xyz.", input)
	if err != nil {
		t.Fatal(err)
	}
	if zone != "996vip.xyz." {
		t.Fatalf("zone = %q, want 996vip.xyz.", zone)
	}
	if got := records[0].RR().Name; got != "_acme-challenge.h" {
		t.Fatalf("record name = %q, want _acme-challenge.h", got)
	}
	if got := libdns.AbsoluteName(records[0].RR().Name, zone); got != "_acme-challenge.h.996vip.xyz." {
		t.Fatalf("absolute name = %q", got)
	}
}

func TestCanonicalZoneLeavesCorrectZoneAlone(t *testing.T) {
	p := &zoneListerProvider{zones: []libdns.Zone{{Name: "996vip.xyz."}}}
	c := &Checked{inner: p, logger: zap.NewNop()}
	input := []libdns.Record{libdns.RR{Type: "TXT", Name: "_acme-challenge.h", Data: "token"}}

	zone, records, err := c.canonicalZone(context.Background(), "996vip.xyz.", input)
	if err != nil {
		t.Fatal(err)
	}
	if zone != "996vip.xyz." || records[0].RR().Name != "_acme-challenge.h" {
		t.Fatalf("unexpected rewrite: zone=%q name=%q", zone, records[0].RR().Name)
	}
}

func TestAppendAndDeleteUseCorrectedZone(t *testing.T) {
	p := &zoneListerProvider{zones: []libdns.Zone{{Name: "996vip.xyz."}}}
	c := &Checked{inner: p, logger: zap.NewNop()}
	// A non-TXT record exercises provider rebasing without starting propagation polling.
	input := []libdns.Record{libdns.RR{Type: "A", Name: "_acme-challenge.h.996vip", Data: "192.0.2.1"}}
	added, err := c.AppendRecords(context.Background(), "xyz.", input)
	if err != nil {
		t.Fatal(err)
	}
	if p.appendZone != "996vip.xyz." || added[0].RR().Name != "_acme-challenge.h" {
		t.Fatalf("append zone=%q name=%q", p.appendZone, added[0].RR().Name)
	}
	// CertMagic cleanup passes the original, wrong zone back. The wrapper must
	// remember the corrected zone associated with the provider's returned record.
	if _, err := c.DeleteRecords(context.Background(), "xyz.", added); err != nil {
		t.Fatal(err)
	}
	if p.deleteZone != "996vip.xyz." {
		t.Fatalf("delete zone = %q, want 996vip.xyz.", p.deleteZone)
	}
}
