package cli

import (
	"errors"
	"io"
	"testing"

	"github.com/mikeunge/sshman/internal/profiles"
)

func TestCommands(t *testing.T) {
	errOpened := errors.New("opened")

	for _, tc := range []struct {
		args   []string
		opened bool // reaches the service
		ok     bool
	}{
		{[]string{}, false, true},
		{[]string{"--help"}, false, true},
		{[]string{"-h"}, false, true},
		{[]string{"--version"}, false, true},
		{[]string{"lsit"}, false, false},
		{[]string{"--list"}, false, false},
		{[]string{"list"}, true, false},
		{[]string{"ls"}, true, false},
		{[]string{"new", "--no-encrypt"}, true, false},
		{[]string{"connect", "web"}, true, false},
		{[]string{"connect", "a", "b"}, false, false},
		{[]string{"export", "3", "--decrypt", "--output=x.csv"}, true, false},
		{[]string{"cp", "a"}, false, false},
		{[]string{"import"}, false, false},
	} {
		app := App{Name: "sshman", Version: "0", Open: func() (*profiles.ProfileService, func(), error) {
			return nil, nil, errOpened
		}}
		cmd := app.New()
		cmd.SetArgs(tc.args)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)

		err := cmd.Execute()
		if errors.Is(err, errOpened) != tc.opened || (err == nil) != tc.ok {
			t.Errorf("%v: got %v", tc.args, err)
		}
	}
}
