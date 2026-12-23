package rotation

import (
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// spanNames returns exported span names in end order (children end before
// the root), dropping consecutive repeats of idle ticks (watch, await_*).
func spanNames(spans tracetest.SpanStubs) []string {
	var out []string
	for _, s := range spans {
		if n := len(out); n > 0 && out[n-1] == s.Name && (strings.HasPrefix(s.Name, "molt.watch") || strings.HasPrefix(s.Name, "molt.await")) {
			continue
		}
		out = append(out, s.Name)
	}
	return out
}

func checkTree(t *testing.T, spans tracetest.SpanStubs, r *Run) tracetest.SpanStub {
	t.Helper()
	root := spans[len(spans)-1]
	if root.Name != SpanRotation || root.Parent.IsValid() {
		t.Fatalf("last span should be the root %s, got %s", SpanRotation, root.Name)
	}
	ids := map[string]string{} // span id -> name
	for _, s := range spans {
		ids[s.SpanContext.SpanID().String()] = s.Name
		if s.SpanContext.TraceID() != root.SpanContext.TraceID() {
			t.Fatalf("%s is in another trace", s.Name)
		}
	}
	for _, s := range spans[:len(spans)-1] {
		p := ids[s.Parent.SpanID().String()]
		switch {
		case s.Name == SpanConsumer && p != SpanName(Refresh) && p != SpanName(Rollback):
			t.Fatalf("consumer span parent is %q", p)
		case s.Name != SpanConsumer && s.Parent.SpanID() != root.SpanContext.SpanID():
			t.Fatalf("%s is not a child of the root", s.Name)
		}
	}
	if r.TraceID != root.SpanContext.TraceID().String() {
		t.Fatal("run trace id differs from the root span")
	}
	for _, ev := range r.Events {
		if ev.TraceID != r.TraceID || ev.SpanID == "" || ids[ev.SpanID] == "" {
			t.Fatalf("event %s->%s not tied to a span of this trace", ev.From, ev.To)
		}
	}
	return root
}

func TestTraceHappyPath(t *testing.T) {
	h := newHarness(t, "api", true, false)
	r := h.run()
	h.now = h.now.Add(8 * 24 * time.Hour)
	h.advance(r)
	r.Approve()
	h.advance(r)
	spans := h.spans.GetSpans()
	want := []string{"molt.due", "molt.plan", "molt.mint", "molt.test", "molt.write",
		"molt.consumer.refresh", "molt.refresh", "molt.verify", "molt.probe", "molt.keep",
		"molt.disable_old", "molt.watch", "molt.await_approval", "molt.delete_old", "molt.rotation"}
	if got := spanNames(spans); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("spans\n got %v\nwant %v", got, want)
	}
	root := checkTree(t, spans, r)
	if root.Status.Code == codes.Error {
		t.Fatal("successful run marked as error")
	}
	if !hasAttr(root, "molt.outcome", "done") {
		t.Fatal("root span lacks molt.outcome=done")
	}
}

func TestTraceRollback(t *testing.T) {
	h := newHarness(t, "console", true, false)
	h.prov.onProbe = func() { h.prov.badAfter(newVal) }
	r := h.run()
	r.Paste([]byte(newVal))
	h.advance(r)
	spans := h.spans.GetSpans()
	want := []string{"molt.due", "molt.plan", "molt.mint", "molt.await_human", "molt.test", "molt.write",
		"molt.consumer.refresh", "molt.refresh", "molt.verify", "molt.probe",
		"molt.consumer.refresh", "molt.rollback", "molt.rotation"}
	if got := spanNames(spans); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("spans\n got %v\nwant %v", got, want)
	}
	root := checkTree(t, spans, r)
	if !hasAttr(root, "molt.outcome", "rolled_back") {
		t.Fatal("root span lacks molt.outcome=rolled_back")
	}
	for _, s := range spans {
		if s.Name == "molt.probe" {
			found := false
			for _, ev := range s.Events {
				found = found || ev.Name == "molt.rollback"
			}
			if !found {
				t.Fatal("probe span has no molt.rollback event")
			}
		}
	}
}

func TestTraceBrokenIsError(t *testing.T) {
	h := newHarness(t, "api", false, false)
	h.prov.bad[newVal] = true
	r := h.run()
	root := checkTree(t, h.spans.GetSpans(), r)
	if root.Status.Code != codes.Error {
		t.Fatal("broken run not marked as error on the root span")
	}
}

func TestTraceNoValues(t *testing.T) {
	h := newHarness(t, "console", true, false)
	h.prov.onProbe = func() { h.prov.badAfter(newVal) }
	r := h.run()
	r.Paste([]byte(newVal))
	h.advance(r)
	for _, s := range h.spans.GetSpans() {
		all := s.Name
		for _, a := range s.Attributes {
			all += " " + a.Value.Emit()
		}
		for _, ev := range s.Events {
			for _, a := range ev.Attributes {
				all += " " + a.Value.Emit()
			}
		}
		if strings.Contains(all, "OLDOLD") || strings.Contains(all, "NEWNEW") {
			t.Fatalf("span %s carries a value", s.Name)
		}
	}
}

func hasAttr(s tracetest.SpanStub, k, v string) bool {
	for _, a := range s.Attributes {
		if string(a.Key) == k && a.Value.Emit() == v {
			return true
		}
	}
	return false
}
