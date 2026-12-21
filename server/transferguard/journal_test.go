package transferguard

import (
	"os"
	"strings"
	"testing"
)

func TestReceipt(t *testing.T) {
	root := t.TempDir()
	id := "11111111-2222-3333-4444-555555555555"
	a := strings.Repeat("a", 32)
	b := strings.Repeat("b", 32)
	if Blocks(root, id) {
		t.Fatal("absent receipt blocks")
	}
	if e := Begin(root, id, a, "target"); e != nil {
		t.Fatal(e)
	}
	if !Blocks(root, id) {
		t.Fatal("pending not blocked")
	}
	if Begin(root, id, b, "target") == nil {
		t.Fatal("overwrote attempt")
	}
	if Acknowledge(root, id, a, true) == nil {
		t.Fatal("pending success")
	}
	if Verified(root, id, b) == nil {
		t.Fatal("wrong attempt verified")
	}
	if e := Verified(root, id, a); e != nil {
		t.Fatal(e)
	}
	if Verified(root, id, a) == nil {
		t.Fatal("repeated transition")
	}
	if Acknowledge(root, id, a, false) == nil {
		t.Fatal("verified data discarded")
	}
	if e := Acknowledge(root, id, a, true); e != nil {
		t.Fatal(e)
	}
	if Blocks(root, id) {
		t.Fatal("acknowledged blocks")
	}
	if e := Begin(root, id, a, "source"); e != nil {
		t.Fatal(e)
	}
	if Verified(root, id, a) == nil || Acknowledge(root, id, a, true) == nil {
		t.Fatal("source cannot release itself")
	}
	p, _ := Path(root, id)
	if e := os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if !Blocks(root, id) {
		t.Fatal("corruption not blocked")
	}
}
func TestReviewedRelease(t *testing.T) {
	root := t.TempDir()
	review := t.TempDir()
	if e := os.Chmod(review, 0700); e != nil {
		t.Fatal(e)
	}
	id := "11111111-2222-3333-4444-555555555555"
	a := strings.Repeat("a", 32)
	if e := Begin(root, id, a, "source"); e != nil {
		t.Fatal(e)
	}
	if ReleaseReviewed(root, id, a, "target", review) == nil {
		t.Fatal("wrong side accepted")
	}
	if e := ReleaseReviewed(root, id, a, "source", review); e != nil {
		t.Fatal(e)
	}
	if Blocks(root, id) {
		t.Fatal("still blocked")
	}
	if e := Begin(root, id, a, "source"); e != nil {
		t.Fatal(e)
	}
	if ReleaseReviewed(root, id, a, "source", review) == nil {
		t.Fatal("archived receipt overwritten")
	}
}
