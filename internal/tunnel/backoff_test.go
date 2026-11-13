package tunnel

import (
	"testing"
	"time"
)

func TestBackoffProgression(t *testing.T) {
	b := NewBackoff(time.Second, 5*time.Second)
	b.randFloat = func() float64 { return 0 }

	want := []time.Duration{1, 2, 4, 5, 5}
	for i, seconds := range want {
		if got, want := b.Next(), seconds*time.Second; got != want {
			t.Fatalf("Next() call %d = %v, want %v", i+1, got, want)
		}
	}
	if got, want := b.Attempt(), len(want); got != want {
		t.Fatalf("Attempt() = %d, want %d", got, want)
	}
}

func TestBackoffJitter(t *testing.T) {
	b := NewBackoff(10*time.Second, time.Minute)

	b.randFloat = func() float64 { return 1 }
	if got, want := b.Next(), 12*time.Second; absDiff(got, want) > time.Millisecond {
		t.Fatalf("Next() with +100%% jitter = %v, want about %v", got, want)
	}

	b.Reset()
	b.randFloat = func() float64 { return -1 }
	if got, want := b.Next(), 8*time.Second; absDiff(got, want) > time.Millisecond {
		t.Fatalf("Next() with -100%% jitter = %v, want about %v", got, want)
	}
}

func TestBackoffReset(t *testing.T) {
	b := NewBackoff(time.Second, time.Minute)
	b.randFloat = func() float64 { return 0 }

	_ = b.Next() // 1s
	_ = b.Next() // 2s
	b.Reset()
	if got := b.Attempt(); got != 0 {
		t.Fatalf("Attempt() after Reset = %d, want 0", got)
	}
	if got, want := b.Next(), time.Second; got != want {
		t.Fatalf("Next() after Reset = %v, want %v", got, want)
	}
}

func TestBackoffClampsMax(t *testing.T) {
	b := NewBackoff(5*time.Second, 5*time.Second)
	b.randFloat = func() float64 { return 0 }
	if got, want := b.Next(), 5*time.Second; got != want {
		t.Fatalf("Next() = %v, want %v", got, want)
	}
	if got, want := b.Next(), 5*time.Second; got != want {
		t.Fatalf("Next() = %v, want %v", got, want)
	}
}

func absDiff(a, b time.Duration) time.Duration {
	if a > b {
		return a - b
	}
	return b - a
}
