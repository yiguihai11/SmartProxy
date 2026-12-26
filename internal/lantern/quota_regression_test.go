package lantern

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestDatacapParsing_RejectsNonDatacapJSON(t *testing.T) {
	cases := []string{
		`{}`,
		`{"error":"unauthorized 40012"}`,
		`{"enabled":true}`,
		`{"usage":null}`,
	}
	for _, raw := range cases {
		res, err := parseDatacap([]byte(raw), 1024)
		if err == nil {
			t.Errorf("parseDatacap(%s) should fail, got %+v", raw, res)
		}
		if res.QuotaOK {
			t.Errorf("parseDatacap(%s) must not report QuotaOK", raw)
		}
	}
}

func TestDatacapParsing_ExplicitlyDisabledIsUnlimited(t *testing.T) {
	res, err := parseDatacap([]byte(`{"enabled":false}`), 1024)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.QuotaOK {
		t.Fatalf("enabled=false should be unmetered: %+v", res)
	}
}

type rewriteTransport struct {
	target *url.URL
}

func (rt rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = rt.target.Scheme
	clone.URL.Host = rt.target.Host
	clone.Host = rt.target.Host
	return http.DefaultTransport.RoundTrip(clone)
}

func TestReportFailure_QuotaCheckErrorDoesNotExhaustAccount(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream down", http.StatusInternalServerError)
	}))
	defer srv.Close()

	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	am := &AccountManager{
		maxAccounts:    5,
		minRemainBytes: 1024,
		accounts: []Account{
			{DeviceID: "dev1", UserID: 1, ProToken: "tok", QuotaOK: true},
		},
	}
	acc := &am.accounts[0]
	c := &Client{
		cfg:            Config{MinRemainBytes: 1024},
		httpClient:     &http.Client{Transport: rewriteTransport{target: target}},
		accMgr:         am,
		currentAccount: acc,
		currentNodes:   []json.RawMessage{json.RawMessage(`{"tag":"node-1"}`)},
	}

	nodes, rotated, err := c.ReportFailure(context.Background())
	if err != nil {
		t.Fatalf("ReportFailure returned error: %v", err)
	}
	if rotated {
		t.Fatal("transient quota check failure must not rotate account")
	}
	if len(nodes) != 1 {
		t.Fatalf("expected existing nodes to be kept, got %d", len(nodes))
	}

	am.mu.Lock()
	defer am.mu.Unlock()
	if am.accounts[0].ExhaustedUntil != 0 || !am.accounts[0].QuotaOK {
		t.Fatalf("account must not be marked exhausted: %+v", am.accounts[0])
	}
}
