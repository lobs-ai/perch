package metrics

import "testing"

func TestIngestBucketsAndAvg(t *testing.T) {
	a := New()
	a.ingest(`{"msg":"handled request","status":200,"duration":0.010,"request":{"host":"app.perch.test"}}`)
	a.ingest(`{"msg":"handled request","status":404,"duration":0.020,"request":{"host":"app.perch.test:443"}}`)
	a.ingest(`{"msg":"handled request","status":503,"duration":0.030,"request":{"host":"other.perch.test"}}`)

	snap := a.Snapshot()
	app := snap["app.perch.test"] // :443 stripped, so both count here
	if app.Requests != 2 {
		t.Fatalf("want 2 requests, got %d", app.Requests)
	}
	if app.Status2xx != 1 || app.Status4xx != 1 {
		t.Fatalf("status buckets wrong: %+v", app)
	}
	if app.AvgMs != 15 { // (10 + 20) / 2
		t.Fatalf("avg ms = %v, want 15", app.AvgMs)
	}
	if snap["other.perch.test"].Status5xx != 1 {
		t.Fatalf("5xx not counted: %+v", snap["other.perch.test"])
	}
}

func TestIngestIgnoresJunk(t *testing.T) {
	a := New()
	a.ingest("not json")
	a.ingest(`{"msg":"something","status":200}`) // no host
	if len(a.Snapshot()) != 0 {
		t.Fatal("junk lines should not create stats")
	}
}
