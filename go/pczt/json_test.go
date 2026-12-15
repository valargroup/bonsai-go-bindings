package pczt

import "testing"

func TestDecodeReviewRefusesUnknownFields(t *testing.T) {
	if _, err := decodeReview([]byte(`{"fee":1,"extra":2}`)); err == nil {
		t.Fatal("decodeReview accepted an unknown field")
	}
	if _, err := decodeReview([]byte(`{"planned":[{"digest":"00"}]}`)); err == nil {
		t.Fatal("decodeReview accepted a short digest")
	}
	r, err := decodeReview([]byte(`{"fee":1}`))
	if err != nil || r.Fee != 1 {
		t.Fatalf("decodeReview: %+v, %v", r, err)
	}
}
