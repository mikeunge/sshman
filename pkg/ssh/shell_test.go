package ssh

import (
	"errors"
	"os"
	"slices"
	"testing"
)

func TestForwardResize(t *testing.T) {
	winch := make(chan os.Signal, 3)
	for range 3 {
		winch <- os.Interrupt
	}
	close(winch)

	calls := 0
	getSize := func() (int, int, error) {
		calls++
		if calls == 2 {
			return 0, 0, errors.New("no size")
		}
		return 100 + calls, 40 + calls, nil
	}

	var got [][2]int
	forwardResize(winch, getSize, func(h, w int) error {
		got = append(got, [2]int{h, w})
		return nil
	})

	if want := [][2]int{{41, 101}, {43, 103}}; !slices.Equal(got, want) {
		t.Fatalf("got (h, w) %v, want %v", got, want)
	}
}
