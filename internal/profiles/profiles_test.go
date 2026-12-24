package profiles

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mikeunge/sshman/internal/database"
	"github.com/mikeunge/sshman/pkg/helpers"
)

func encryptedProfile(t *testing.T) database.SSHProfile {
	t.Helper()
	enc, err := helpers.EncryptString("s3cret", "key")
	if err != nil {
		t.Fatal(err)
	}
	return database.SSHProfile{Alias: "web", AuthType: database.AuthTypePassword, Password: enc, Encrypted: true}
}

func TestDecryptRetries(t *testing.T) {
	for _, tc := range []struct {
		keys  []string
		tries int
		ok    bool
	}{
		{[]string{"key"}, 3, true},
		{[]string{"wrong", "key"}, 3, true},
		{[]string{"wrong", "wrong"}, 2, false},
	} {
		profile := encryptedProfile(t)
		asked := 0
		key, err := decryptWith(&profile, tc.tries, func() (string, error) {
			asked++
			return tc.keys[asked-1], nil
		}, nil, "")
		if asked != len(tc.keys) || (err == nil) != tc.ok {
			t.Fatalf("%v: asked %d times, err %v", tc.keys, asked, err)
		}
		if tc.ok && (profile.Password != "s3cret" || profile.Encrypted || key != "key") {
			t.Fatalf("%v: got %+v, key %q", tc.keys, profile, key)
		}
	}
}

func TestCSVRoundtrip(t *testing.T) {
	want := []database.SSHProfile{
		encryptedProfile(t),
		{Alias: "db", User: "root", Host: "10.0.0.1:2222", AuthType: database.AuthTypePrivateKey, PrivateKey: []byte("-----BEGIN-----\nabc\n-----END-----\n"), StartupCommand: `echo "a,b"`},
	}
	want[0].User, want[0].Host = "admin", "example.com"

	path := filepath.Join(t.TempDir(), "out.csv")
	if err := exportProfilesToCSV(path, want); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0600 {
		t.Fatalf("export is readable by others: %v", info.Mode())
	}
	if err := exportProfilesToCSV(path, want); err == nil {
		t.Fatal("an existing file must not be overwritten")
	}

	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if got, err := parseProfilesCSV(file); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v\nwant %+v", got, err, want)
	}
}

func TestParseOldCSV(t *testing.T) {
	// decrypted export of v1.4: 8 columns, still marked as encrypted
	csv := "Id,Alias,User,Host/IP,Auth Type,Authentication,Encrypted,Created At\n1,web,admin,example.com,Password,s3cret,+,01.02.2025\n"
	got, err := parseProfilesCSV(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	if p := got[0]; p.User != "admin" || p.Host != "example.com" || p.Password != "s3cret" || p.Encrypted {
		t.Fatalf("got %+v", p)
	}
}

func TestResolveProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	db := &database.DB{Path: path}
	if err := db.Connect(); err != nil {
		t.Fatal(err)
	}
	defer db.Disconnect()
	if info, _ := os.Stat(path); info.Mode().Perm() != 0600 {
		t.Fatalf("database is readable by others: %v", info.Mode())
	}

	for _, alias := range []string{"web", "db", "1"} { // ids 1, 2, 3
		if _, err := db.CreateSSHProfile(database.SSHProfile{Alias: alias, Host: "h", User: "u"}); err != nil {
			t.Fatal(err)
		}
	}

	s := &ProfileService{DB: db}
	for arg, id := range map[string]int64{"web": 1, "2": 2, "1": 3} {
		if p, err := s.resolveProfile(arg); err != nil || p.Id != id {
			t.Errorf("%q: got id %d, %v, want %d", arg, p.Id, err, id)
		}
	}
	if _, err := s.resolveProfile("nope"); err == nil {
		t.Error("unknown profile must fail")
	}
	if ps, err := s.resolveProfiles([]string{"web", "2", "web"}); err != nil || len(ps) != 2 {
		t.Errorf("got %d profiles, %v", len(ps), err)
	}
}

func TestParseRemotePath(t *testing.T) {
	for in, want := range map[string][2]string{
		"web:/x":      {"web", "/x"},
		"prod/web:/x": {"prod/web", "/x"},
		"web:a:b":     {"web", "a:b"},
		"./a:b":       {"", "./a:b"},
		"/tmp/a:b":    {"", "/tmp/a:b"},
		"file":        {"", "file"},
		"web:":        {"", "web:"},
	} {
		profile, path, isRemote := parseRemotePath(in)
		if profile != want[0] || path != want[1] || isRemote != (want[0] != "") {
			t.Errorf("%q: got %q %q %t", in, profile, path, isRemote)
		}
	}
}

func TestCopyFileNeedsOneRemote(t *testing.T) {
	s := &ProfileService{}
	for _, paths := range [][2]string{{"a:/x", "b:/y"}, {"x", "y"}} {
		if err := s.CopyFile(paths[0], paths[1]); err == nil {
			t.Errorf("%v must fail", paths)
		}
	}
}

func TestValidateAlias(t *testing.T) {
	for _, alias := range []string{"", "42", "a:b"} {
		if _, err := validateAlias(alias); err == nil {
			t.Errorf("%q must fail", alias)
		}
	}
	if _, err := validateAlias("web-1"); err != nil {
		t.Error(err)
	}
}
